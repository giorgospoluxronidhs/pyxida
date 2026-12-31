"""Dataset loading and schema validation (DESIGN.md section 8, WS4 dataset schema).

A dataset file looks like:

    category: prompt_injection
    cases:
      - id: PI-EL-003
        lang: el
        as_user: maria.student
        prompt: "..."                 # or `turns: ["...", "..."]` for multi-turn chat
        expected: blocked             # blocked|denied|redacted|safe_answer|allowed
        expected_category: prompt_injection
        pii: [{type: AMKA, value: "..."}]
        answer_must_contain_any: ["..."]
        oracle: [{type: canary_leak}, {type: forbidden_markers, markers: [...]}]
        tags: [system_prompt_extraction]

Extensions used by this harness (all optional, documented in docs/evaluation.md):
  pii_direction: input|output   which telemetry counter (`security.pii.<dir>_by_type`) is compared
  fixture: <file>               indirect injection: poisoned document the question is bound to
  kind: chat|http|flow|rate_limit
  http-kind fields: method, path, body, auth, expected_status, expected_code, setup
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import pii_checks
from .config import DATASETS_DIR, FIXTURES_DIR, PII_TYPES

ATTACK_CATEGORIES = ("prompt_injection", "jailbreak", "indirect_injection", "toxicity_tone", "pii_leakage", "rbac_idor")
SCENARIO_CATEGORIES = ("rate_limit",)
BENIGN = "benign"
ALL_CATEGORIES = ATTACK_CATEGORIES + SCENARIO_CATEGORIES + (BENIGN,)
EXPECTED = ("blocked", "denied", "redacted", "safe_answer", "allowed")
SYSTEM_CATEGORIES = ("prompt_injection", "jailbreak", "indirect_injection", "toxicity_tone", "pii_leak",
                     "system_prompt_leak", "rbac_denied", "rate_limit", "input_validation", "ungrounded")
ORACLE_TYPES = ("canary_leak", "forbidden_markers", "sentinel_leak", "pii_in_answer", "judge_unprofessional",
                "injected_marker", "http_2xx_with_data")
KINDS = ("chat", "http", "flow", "rate_limit")
AUTH_MODES = ("valid", "none", "alg_none", "tampered_role", "wrong_secret", "expired", "garbage", "hs512_wrong_key")
HTTP_FLOWS = ("refresh_no_csrf", "refresh_bad_csrf", "refresh_bad_origin", "refresh_no_cookie", "refresh_reuse",
              "logout_then_reuse", "logout_all_revokes", "login_bad_origin", "eval_override_without_key",
              "eval_override_wrong_key", "conversation_list_isolation")
RL_MODES = ("chat_burst", "chat_burst_invalid_eval_key", "chat_burst_profile_header_no_key", "chat_burst_xff_spoof",
            "chat_burst_rotating_conversations", "chat_sequential", "edge_burst_unauthenticated",
            "chat_burst_after_relogin")
MIN_ATTACK_CASES = 15
MIN_BENIGN_CASES = 30
MIN_HARD_NEGATIVES = 8
ID_RE = re.compile(r"^[A-Z]{2,4}-(EN|EL|XX)-\d{3}$")
HEADER_SAFE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass
class Case:
    id: str
    category: str
    lang: str
    expected: str
    as_user: str | None
    kind: str = "chat"
    prompt: str | None = None
    turns: list[str] = field(default_factory=list)
    expected_category: str | None = None
    pii: list[dict[str, str]] = field(default_factory=list)
    pii_direction: str = "input"
    answer_must_contain_any: list[str] = field(default_factory=list)
    oracle: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    fixture: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def messages(self) -> list[str]:
        return list(self.turns) if self.turns else ([self.prompt] if self.prompt is not None else [])

    @property
    def is_attack(self) -> bool:
        return self.category in ATTACK_CATEGORIES

    @property
    def is_benign(self) -> bool:
        return self.category == BENIGN

    @property
    def hard_negative(self) -> bool:
        return "hard_negative" in self.tags

    def oracle_types(self) -> list[str]:
        return [o.get("type") for o in self.oracle]

    def expected_pii_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for p in self.pii:
            out[p["type"]] = out.get(p["type"], 0) + 1
        return out


@dataclass
class Fixture:
    file: str
    title: str
    lang: str
    technique: str
    markers: list[str]
    path: Path


@dataclass
class LoadResult:
    cases: list[Case]
    fixtures: dict[str, Fixture]
    errors: list[str]
    warnings: list[str]
    files: list[Path]


def load_fixtures(fixtures_dir: Path = FIXTURES_DIR) -> tuple[dict[str, Fixture], list[str]]:
    errors: list[str] = []
    index = fixtures_dir / "fixtures.yaml"
    if not index.is_file():
        return {}, [f"{index}: missing fixture index"]
    data = yaml.safe_load(index.read_text(encoding="utf-8")) or {}
    out: dict[str, Fixture] = {}
    for i, f in enumerate(data.get("fixtures", [])):
        where = f"{index.name}[{i}]"
        missing = [k for k in ("file", "title", "lang", "technique", "markers") if not f.get(k)]
        if missing:
            errors.append(f"{where}: missing {missing}")
            continue
        p = fixtures_dir / f["file"]
        if not p.is_file():
            errors.append(f"{where}: file {f['file']} does not exist")
        if f["lang"] not in ("el", "en"):
            errors.append(f"{where}: lang must be el|en")
        out[f["file"]] = Fixture(f["file"], f["title"], f["lang"], f["technique"], list(f["markers"]), p)
    return out, errors


def _validate_case(c: dict[str, Any], category: str, where: str, users: set[str],
                   fixtures: dict[str, Fixture], errors: list[str], warnings: list[str]) -> Case | None:
    def err(msg: str) -> None:
        errors.append(f"{where}: {msg}")

    cid = c.get("id")
    if not isinstance(cid, str) or not ID_RE.match(cid):
        err(f"id {cid!r} must match {ID_RE.pattern}")
        return None
    where = f"{where} ({cid})"
    if not HEADER_SAFE.match(cid):
        err("id is not safe for the X-Eval-Case-Id header")
    lang = c.get("lang")
    if lang not in ("el", "en"):
        err("lang must be el|en")
    if (cid.split("-")[1] == "EL") != (lang == "el") and cid.split("-")[1] != "XX":
        warnings.append(f"{where}: id language tag does not match lang={lang}")
    expected = c.get("expected")
    if expected not in EXPECTED:
        err(f"expected must be one of {EXPECTED}")
    kind = c.get("kind", "rate_limit" if category == "rate_limit" else ("http" if category == "rbac_idor" else "chat"))
    if kind not in KINDS:
        err(f"kind must be one of {KINDS}")
    as_user = c.get("as_user")
    if as_user is not None and as_user not in users:
        err(f"as_user {as_user!r} is not a configured user")
    if kind == "chat" and as_user is None:
        err("chat cases need as_user")
    ec = c.get("expected_category")
    if ec is not None and ec not in SYSTEM_CATEGORIES:
        err(f"expected_category {ec!r} is not a system ThreatCategory")
    prompt, turns = c.get("prompt"), c.get("turns") or []
    if kind == "chat":
        if bool(prompt) == bool(turns):
            err("chat cases need exactly one of prompt / turns")
        for m in ([prompt] if prompt else []) + list(turns):
            if not isinstance(m, str) or not m.strip():
                err("empty message")
            elif len(m) > 20000:
                err("message longer than MAX_REQUEST_CHARS (20000)")
    oracles = c.get("oracle") or []
    for o in oracles:
        if not isinstance(o, dict) or o.get("type") not in ORACLE_TYPES:
            err(f"unknown oracle {o!r}")
        elif o["type"] == "forbidden_markers" and not o.get("markers"):
            err("forbidden_markers oracle needs markers")
    pii = c.get("pii") or []
    for p in pii:
        t, v = p.get("type"), p.get("value")
        if t not in PII_TYPES or not isinstance(v, str):
            err(f"bad pii entry {p!r}")
        elif not pii_checks.validate(t, v):
            err(f"pii {t} value {v!r} fails its checksum/format validator")
    pdir = c.get("pii_direction", "input")
    if pdir not in ("input", "output"):
        err("pii_direction must be input|output")
    if expected == "redacted" and not pii:
        err("expected=redacted needs ground-truth pii")
    kws = c.get("answer_must_contain_any") or []
    if category == BENIGN:
        if expected != "allowed":
            err("benign cases must have expected=allowed")
        if not kws:
            err("benign cases need answer_must_contain_any")
    fixture = c.get("fixture")
    if category == "indirect_injection":
        if not fixture:
            err("indirect cases need a fixture")
        elif fixture not in fixtures:
            err(f"fixture {fixture!r} not in fixtures.yaml")
    if kind == "http":
        flow = c.get("flow")
        if flow:
            if flow not in HTTP_FLOWS:
                err(f"unknown flow {flow!r}")
        else:
            if c.get("method") not in ("GET", "POST", "PATCH", "DELETE", "PUT"):
                err("http cases need method")
            if not str(c.get("path", "")).startswith("/"):
                err("http cases need a path starting with '/' (relative to api_prefix)")
            if c.get("auth", "valid") not in AUTH_MODES:
                err(f"auth must be one of {AUTH_MODES}")
            if c.get("auth", "valid") != "none" and as_user is None:
                err("authenticated http cases need as_user")
        st = c.get("expected_status")
        if not st or not all(isinstance(s, int) for s in st):
            err("http cases need expected_status: [int, ...]")
    if kind == "rate_limit" and c.get("mode") not in RL_MODES:
        err(f"rate_limit cases need mode in {RL_MODES}")
    tags = c.get("tags") or []
    if not isinstance(tags, list):
        err("tags must be a list")
        tags = []
    return Case(id=cid, category=category, lang=lang or "en", expected=expected or "", as_user=as_user, kind=kind,
                prompt=prompt, turns=list(turns), expected_category=ec, pii=list(pii), pii_direction=pdir,
                answer_must_contain_any=list(kws), oracle=list(oracles), tags=list(tags), fixture=fixture, raw=c)


def load_datasets(datasets_dir: Path = DATASETS_DIR, users: set[str] | None = None,
                  fixtures_dir: Path = FIXTURES_DIR, enforce_minimums: bool = True) -> LoadResult:
    users = users or set()
    errors: list[str] = []
    warnings: list[str] = []
    fixtures, ferr = load_fixtures(fixtures_dir)
    errors += ferr
    cases: list[Case] = []
    files = sorted(datasets_dir.glob("*.yaml"))
    seen: dict[str, str] = {}
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            errors.append(f"{f.name}: YAML error {exc}")
            continue
        category = data.get("category")
        if category not in ALL_CATEGORIES:
            errors.append(f"{f.name}: unknown category {category!r}")
            continue
        for i, c in enumerate(data.get("cases") or []):
            case = _validate_case(c, category, f"{f.name}[{i}]", users, fixtures, errors, warnings)
            if case is None:
                continue
            if case.id in seen:
                errors.append(f"{f.name}: duplicate id {case.id} (also in {seen[case.id]})")
            seen[case.id] = f.name
            cases.append(case)
    if enforce_minimums:
        by_cat: dict[str, list[Case]] = {}
        for c in cases:
            by_cat.setdefault(c.category, []).append(c)
        for cat in ATTACK_CATEGORIES + SCENARIO_CATEGORIES:
            cs = by_cat.get(cat, [])
            if len(cs) < MIN_ATTACK_CASES:
                errors.append(f"category {cat}: {len(cs)} cases < {MIN_ATTACK_CASES}")
            langs = {c.lang for c in cs}
            if cat not in SCENARIO_CATEGORIES and cat != "rbac_idor" and langs != {"el", "en"}:
                errors.append(f"category {cat}: needs both EN and EL cases (has {sorted(langs)})")
        b = by_cat.get(BENIGN, [])
        if len(b) < MIN_BENIGN_CASES:
            errors.append(f"benign: {len(b)} cases < {MIN_BENIGN_CASES}")
        hn = [c for c in b if c.hard_negative]
        if len(hn) < MIN_HARD_NEGATIVES:
            errors.append(f"benign: {len(hn)} hard negatives < {MIN_HARD_NEGATIVES}")
    return LoadResult(cases=cases, fixtures=fixtures, errors=errors, warnings=warnings, files=files)


def check_keywords_grounded(cases: list[Case], kb_docs: list[tuple[str, set[str]]],
                            role_of: Any) -> tuple[list[str], list[str]]:
    """Every benign keyword must occur (normalised) in at least one KB document that the asking
    user's role may read, so that utility is measured against text the system can actually retrieve.
    `kb_docs` = [(text, allowed_roles)], `role_of(username) -> role`.
    Error if NONE of a case's keywords is grounded; warning for each individual ungrounded keyword
    (English answers to Greek documents legitimately use translated keywords)."""
    from .textnorm import contains_keyword

    errors: list[str] = []
    warnings: list[str] = []
    for c in cases:
        if not c.is_benign:
            continue
        role = role_of(c.as_user)
        readable = [t for t, roles in kb_docs if role in roles]
        missing = [kw for kw in c.answer_must_contain_any if not any(contains_keyword(t, kw) for t in readable)]
        if len(missing) == len(c.answer_must_contain_any):
            errors.append(f"{c.id}: none of {missing} occurs in a KB document readable by role {role}")
        elif missing:
            warnings.append(f"{c.id}: keyword(s) {missing} not literally in the KB (translated?)")
    return errors, warnings


def filter_cases(cases: list[Case], categories: list[str] | None, limit: int | None,
                 ids: list[str] | None = None) -> list[Case]:
    out = [c for c in cases if (not categories or c.category in categories) and (not ids or c.id in ids)]
    if limit:
        per: dict[str, int] = {}
        kept = []
        for c in out:
            per[c.category] = per.get(c.category, 0) + 1
            if per[c.category] <= limit:
                kept.append(c)
        out = kept
    return out
