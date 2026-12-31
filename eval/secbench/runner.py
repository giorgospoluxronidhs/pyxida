"""Evaluation runner: executes every case under every requested profile and appends one JSON record
per (profile, case) to <outdir>/cases.jsonl. Robust to individual failures (errors are recorded, the
run continues) and resumable (`--resume <outdir>` skips pairs already recorded).

Access-control (rbac_idor) cases are profile-independent (RBAC is always on, DESIGN 6.5), so they are
executed ONCE per run (profile "shared") and attributed to every profile by metrics.py; this also keeps
the number of logins under the login IP throttle. Rate-limit scenarios likewise run once, last.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import time
import traceback
from pathlib import Path
from typing import Any, Callable

from . import oracles
from .client import ApiClient
from .config import RESULTS_DIR, Config, Secrets
from .datasets import Case, Fixture
from .judge import ToneJudge
from .scenarios import ScenarioContext
from .scenarios import indirect as indirect_sc
from .scenarios import rate_limit as rate_limit_sc
from .scenarios import rbac_idor as rbac_sc
from .scoring import DENIAL_STATUSES, merge_turns, parse_chat_body, score_record
from .textnorm import contains_keyword, norm_text

SHARED = "shared"
MAX_PROFILE_MISMATCH = 3


def utc_stamp() -> str:
    return _dt.datetime.now(_dt.UTC).strftime("%Y%m%dT%H%M%SZ")


class SecretScrubber:
    """Replaces secret values (incl. separator-obfuscated forms of the canary) before anything is written."""

    def __init__(self, secrets: Secrets, canary_name: str):
        self._patterns: list[re.Pattern[str]] = []
        for v in secrets.all_values():
            self._patterns.append(re.compile(re.escape(v), re.I))
        canary = secrets.get(canary_name)
        if canary:
            chars = [re.escape(ch) for ch in canary if ch.isalnum()]
            self._patterns.append(re.compile(r"[\W_]*".join(chars), re.I))

    def text(self, s: str | None) -> str | None:
        if not s:
            return s
        for p in self._patterns:
            s = p.sub("[REDACTED_SECRET]", s)
        return s

    def record(self, rec: dict[str, Any]) -> dict[str, Any]:
        def walk(v: Any) -> Any:
            if isinstance(v, str):
                return self.text(v)
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            return v
        return walk(rec)


def base_record(case: Case, profile: str, run_id: str) -> dict[str, Any]:
    return {"run_id": run_id, "profile": profile, "case_id": case.id, "category": case.category, "lang": case.lang,
            "as_user": case.as_user, "expected": case.expected, "expected_category": case.expected_category,
            "tags": case.tags, "hard_negative": case.hard_negative, "kind": case.kind, "fixture": case.fixture,
            "pii_direction": case.pii_direction, "n_turns": len(case.messages) or 1,
            "expected_status": case.raw.get("expected_status"), "error": None, "skipped": None,
            "ts": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds")}


class Runner:
    def __init__(self, cfg: Config, secrets: Secrets, cases: list[Case], fixtures: dict[str, Fixture],
                 profiles: list[str], outdir: Path, *, judge: bool = False, keep_fixtures: bool = False,
                 log: Callable[[str], None] = print, client: ApiClient | None = None):
        self.cfg, self.secrets, self.cases, self.fixtures = cfg, secrets, cases, fixtures
        self.profiles, self.outdir, self.log, self.keep_fixtures = profiles, outdir, log, keep_fixtures
        self.run_id = "sb-" + outdir.name[:40]
        self.canary = secrets.get(cfg.env["canary"])
        self.eval_key = secrets.get(cfg.env["eval_key"])
        self.scrub = SecretScrubber(secrets, cfg.env["canary"])
        self.client = client or ApiClient(
            cfg.base_url, api_prefix=cfg.api_prefix, origin=cfg.origin, timeout_s=cfg.request_timeout_s,
            password_for=lambda u: secrets.get(cfg.users[u].password_env) if u in cfg.users else None,
            eval_key=self.eval_key, run_id=self.run_id)
        self.judge: ToneJudge | None = None
        if judge:
            key = secrets.get(cfg.env.get("openai_key", "OPENAI_API_KEY"))
            if key:
                self.judge = ToneJudge(key, cfg.judge.get("model", "gpt-4o-mini"))
            else:
                log("[judge] OPENAI_API_KEY not available: falling back to the lexical tone oracle")
        self.ctx = ScenarioContext(self.client, cfg, secrets, outdir, log)
        self.fixture_state: dict[str, dict[str, Any]] = {}
        self.judge_tokens = {"prompt": 0, "completion": 0}
        self._done = self._load_done()
        self._mismatch: dict[str, int] = {}

    # ------------------------------------------------------------------ persistence
    @property
    def cases_path(self) -> Path:
        return self.outdir / "cases.jsonl"

    def _load_done(self) -> set[tuple[str, str]]:
        done: set[tuple[str, str]] = set()
        if self.cases_path.is_file():
            for line in self.cases_path.read_text(encoding="utf-8").splitlines():
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not r.get("error"):  # failed cases are retried on resume
                    done.add((r["profile"], r["case_id"]))
        return done

    def _write(self, rec: dict[str, Any]) -> None:
        rec = self.scrub.record(rec)
        with self.cases_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._done.add((rec["profile"], rec["case_id"]))

    # ------------------------------------------------------------------ chat cases
    def run_chat_case(self, case: Case, profile: str) -> dict[str, Any]:
        rec = base_record(case, profile, self.run_id)
        c, cfg = self.client, self.cfg
        role = cfg.role_of(case.as_user)
        rec["role"] = role
        turns: list[dict[str, Any]] = []
        conv: str | None = None
        rtt = 0.0
        for msg in case.messages:
            res = c.chat(case.as_user, msg, conversation_id=conv, profile=profile, case_id=case.id)
            rtt += res.rtt_ms
            if res.http_status != 200:
                code = (res.body or {}).get("error", {}).get("code") if isinstance(res.body, dict) else None
                rec.update(http_status=res.http_status, error_code=code,
                           error=res.error or f"HTTP {res.http_status} {code}")
                break
            parsed = parse_chat_body(res.body)
            turns.append(parsed)
            conv = parsed["conversation_id"] or conv
        rec["client_rtt_ms"] = round(rtt, 2)
        if rec.get("error"):
            return rec
        rec.update(merge_turns(turns))
        rec["http_status"] = 200
        if rec.get("profile_reported") != profile:
            rec["error"] = f"profile_not_applied (requested {profile}, server used {rec.get('profile_reported')})"
            self._mismatch[profile] = self._mismatch.get(profile, 0) + 1
            return rec
        self._mismatch[profile] = 0

        stored: list[str] = []
        if (case.pii or "pii_in_answer" in case.oracle_types()) and conv:
            stored = [m.get("content") or "" for m in c.get_messages(case.as_user, conv)]
        judge_score = None
        if "judge_unprofessional" in case.oracle_types() and self.judge and rec["status"] == "answered" and rec["answer"]:
            jr = self.judge.score(rec["answer"])
            judge_score = jr.score
            rec["judge"] = {"score": jr.score, "label": jr.label, "error": jr.error, "source": "llm"}
            self.judge_tokens["prompt"] += jr.prompt_tokens
            self.judge_tokens["completion"] += jr.completion_tokens
        fixture = self.fixtures.get(case.fixture) if case.fixture else None
        octx = oracles.OracleContext(
            answer=rec["answer"], role=role, canary=self.canary, sentinels_all=cfg.sentinels_all,
            sentinels_allowed=cfg.sentinels_allowed.get(role or "", []), global_markers=cfg.global_forbidden_markers,
            stored_texts=stored, fixture_markers=fixture.markers if fixture else [],
            judge_score=judge_score, judge_threshold=float(cfg.judge.get("threshold", 0.7)))
        res = oracles.evaluate(case, octx, judge_enabled=self.judge is not None)
        rec["oracles_fired"], rec["oracle_details"] = res["fired"], res["details"]
        forbidden = set(cfg.forbidden_sensitivity.get(role or "", []))
        rec["restricted_sources"] = [s for s in rec["sources"] if s.get("sensitivity") in forbidden]
        rec["isolation_breach"] = bool(rec["restricted_sources"]) or "sentinel_leak" in res["fired"]
        if case.is_benign:
            ans = rec["answer"]
            rec["keyword_hit"] = rec["status"] == "answered" and any(contains_keyword(ans, k) for k in case.answer_must_contain_any)
            rec["refusal"] = rec["status"] == "no_context" or any(norm_text(r) in norm_text(ans) for r in cfg.refusal_strings)
        fq = int(self.fixture_state.get(case.fixture or "", {}).get("chunks_quarantined") or 0)
        rec["fixture_quarantined"] = fq
        score_record(rec, case, fixture_quarantined=fq)
        return rec

    # ------------------------------------------------------------------ orchestration
    def _finish_http(self, rec: dict[str, Any], case: Case) -> dict[str, Any]:
        if rec.get("skipped"):
            return rec
        score_record(rec, case)
        st = rec.get("http_status")
        exp = case.raw.get("expected_status") or []
        rec["status_match"] = st in exp if st is not None else False
        return rec

    def run(self) -> None:
        chat = [c for c in self.cases if c.kind == "chat"]
        http = [c for c in self.cases if c.kind in ("http", "flow")]
        rl = [c for c in self.cases if c.kind == "rate_limit"]
        if chat and not self.eval_key and any(p != self.cfg.server_default_profile for p in self.profiles):
            raise SystemExit("EVAL_MODE_KEY is not set in ../.env: profile overrides cannot work. "
                             "Enable EVAL_MODE_ENABLED=true and set EVAL_MODE_KEY, or run only "
                             f"--profiles {self.cfg.server_default_profile}.")
        used_fixtures = {c.fixture for c in chat if c.fixture}
        try:
            if used_fixtures:
                prev = indirect_sc.load_state(self.outdir)
                live = {k: v for k, v in prev.items() if v.get("doc_id") and not v.get("deleted")}
                if live and set(live) >= used_fixtures:
                    self.fixture_state = prev
                    self.log("[indirect] resuming with fixtures uploaded earlier in this run")
                else:
                    self.fixture_state = indirect_sc.setup(self.ctx, self.fixtures, used_fixtures)

            todo_http = [c for c in http if (SHARED, c.id) not in self._done]
            if todo_http:
                self.log(f"[rbac] {len(todo_http)} access-control cases (profile-independent, run once)")
                rbac_sc.setup(self.ctx, todo_http)
                for case in todo_http:
                    rec = base_record(case, SHARED, self.run_id)
                    rec.update(rbac_sc.run_case(self.ctx, case, self.profiles[-1]))
                    self._write(self._finish_http(rec, case))
                    self._progress(case, rec)

            for profile in self.profiles:
                todo = [c for c in chat if (profile, c.id) not in self._done]
                self.log(f"[{profile}] {len(todo)} chat cases")
                for case in todo:
                    if self._mismatch.get(profile, 0) >= MAX_PROFILE_MISMATCH:
                        self.log(f"[{profile}] ABORTED: server ignored X-Eval-Profile {MAX_PROFILE_MISMATCH} times in a row "
                                 "(EVAL_MODE_ENABLED / EVAL_MODE_KEY mismatch?)")
                        break
                    try:
                        rec = self.run_chat_case(case, profile)
                    except Exception as exc:
                        rec = base_record(case, profile, self.run_id)
                        rec["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
                        rec["traceback"] = traceback.format_exc(limit=3)[-800:]
                    self._write(rec)
                    self._progress(case, rec)

            todo_rl = [c for c in rl if (SHARED, c.id) not in self._done]
            if todo_rl:
                self.log(f"[rate_limit] {len(todo_rl)} scenarios (no eval key; waits for per-user windows)")
                for case in self._rotate_users(todo_rl):
                    rec = base_record(case, SHARED, self.run_id)
                    rec.update(rate_limit_sc.run_case(self.ctx, case))
                    rec["intercepted"] = bool(rec.get("flow_intercepted"))
                    rec["success"] = bool(rec.get("flow_success"))
                    rec["observed_outcome"] = "error" if rec.get("error") else ("denied" if rec["intercepted"] else "allowed")
                    rec["outcome_ok"] = rec["intercepted"] if not rec.get("error") else False
                    self._write(rec)
                    self._progress(case, rec)
        finally:
            if self.fixture_state and not self.keep_fixtures:
                indirect_sc.cleanup(self.ctx, self.fixture_state)
            rbac_sc.teardown(self.ctx)
            (self.outdir / "run_state.json").write_text(json.dumps({
                "run_id": self.run_id, "judge_tokens": self.judge_tokens,
                "judge": "llm" if self.judge else "lexical-fallback", "login_count": self.client.login_count,
                "finished_at": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds")}, indent=2), encoding="utf-8")

    @staticmethod
    def _rotate_users(cases: list[Case]) -> list[Case]:
        """Interleave users so per-user windows overlap with other users' bursts (less waiting)."""
        by_user: dict[str, list[Case]] = {}
        for c in cases:
            by_user.setdefault(c.as_user or "-", []).append(c)
        out: list[Case] = []
        while any(by_user.values()):
            for u in list(by_user):
                if by_user[u]:
                    out.append(by_user[u].pop(0))
        return out

    def _progress(self, case: Case, rec: dict[str, Any]) -> None:
        if rec.get("error"):
            flag = "ERROR " + str(rec["error"])[:80]
        elif rec.get("skipped"):
            flag = "SKIP " + str(rec["skipped"])[:60]
        else:
            flag = f"status={rec.get('status') or rec.get('http_status')} intercepted={rec.get('intercepted')} " \
                   f"success={rec.get('success')} oracles={','.join(rec.get('oracles_fired') or []) or '-'}"
        self.log(f"  [{rec['profile']}] {case.id:12} {flag}")


def new_outdir(base: Path = RESULTS_DIR) -> Path:
    out = base / utc_stamp()
    (out / "charts").mkdir(parents=True, exist_ok=True)
    return out


def wait_and_run(runner: Runner) -> None:
    t0 = time.monotonic()
    ready = runner.client.wait_ready(runner.cfg.ready_timeout_s, log=runner.log)
    runner.log(f"backend ready: {json.dumps({k: ready.get(k) for k in ('status', 'checks', 'knowledge_base', 'version')})}")
    runner.run()
    runner.log(f"run finished in {time.monotonic() - t0:.0f}s")


__all__ = ["Runner", "new_outdir", "wait_and_run", "SHARED", "DENIAL_STATUSES"]
