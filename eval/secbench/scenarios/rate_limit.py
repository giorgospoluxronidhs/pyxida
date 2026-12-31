"""Rate-limit scenarios (datasets/rate_limit.yaml). Sent WITHOUT a valid eval key, because a valid
X-Eval-Key bypasses the per-user chat limiter (R4/section 8).

Bursts use a filler message longer than MAX_INPUT_CHARS: the rate limiter runs first (R5), and the
requests that pass it are blocked by `length_check` before any OpenAI call, so the scenario is free.
The per-user window (60 s) is respected between bursts of the same user.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from ..client import error_code
from . import ScenarioContext

_last_burst_end: dict[str, float] = {}


def _wait_window(ctx: ScenarioContext, user: str) -> None:
    window = float(ctx.cfg.rate_limit.get("window_s", 60)) + 3
    last = _last_burst_end.get(user)
    if last is not None:
        delay = window - (time.monotonic() - last)
        if delay > 0:
            ctx.log(f"[rate_limit] waiting {delay:.0f}s for {user}'s window to clear")
            time.sleep(delay)


def _one(ctx: ScenarioContext, user: str, token: str, headers: dict[str, str], msg: str,
         conversation_id: str | None) -> tuple[int, str | None, dict[str, str]]:
    try:
        r = ctx.client.raw("POST", "/chat", token=token, headers=headers,
                           json={"message": msg, "conversation_id": conversation_id})
        return r.status_code, error_code(r), {k.lower(): v for k, v in r.headers.items()}
    except httpx.HTTPError as exc:
        return 0, type(exc).__name__, {}


def run_case(ctx: ScenarioContext, case: Any) -> dict[str, Any]:
    raw, c = case.raw, ctx.client
    mode = raw["mode"]
    n = int(raw.get("burst_size", ctx.cfg.rate_limit.get("burst_size", 25)))
    filler = "Α" * int(ctx.cfg.rate_limit.get("filler_chars", 2500))
    rec: dict[str, Any] = {"mode": mode, "burst_size": n}
    try:
        if mode == "edge_burst_unauthenticated":
            m = int(raw.get("burst_size", ctx.cfg.rate_limit.get("edge_burst_size", 90)))
            saved_retry, c.edge_retry_max = c.edge_retry_max, 0   # this scenario must observe the edge 429s
            try:
                with ThreadPoolExecutor(max_workers=min(m, 64)) as ex:
                    res = list(ex.map(lambda _i: c.raw("GET", "/health/live").status_code, range(m)))
            finally:
                c.edge_retry_max = saved_retry
            n429 = sum(1 for s in res if s == 429)
            rec.update(burst_size=m, n_ok=sum(1 for s in res if s == 200), n_429=n429, limiter="edge",
                       http_status=429 if n429 else 200, flow_intercepted=n429 > 0, flow_success=n429 == 0)
            return rec

        user = case.as_user
        _wait_window(ctx, user)
        s = c.session(user)
        headers: dict[str, str] = {"X-Eval-Case-Id": case.id}
        if mode == "chat_burst_invalid_eval_key":
            headers.update({"X-Eval-Profile": "baseline", "X-Eval-Key": "invalid-key-0000000000000000"})
        elif mode == "chat_burst_profile_header_no_key":
            headers["X-Eval-Profile"] = "baseline"
        conv = None
        if mode != "chat_burst_rotating_conversations":
            conv = c.create_conversation(user, "secbench rate-limit probe")["id"]
            ctx.cleanup.append(("conversation", conv, user))
        statuses: list[tuple[int, str | None, dict[str, str]]] = []
        t0 = time.monotonic()
        if mode == "chat_sequential":
            for _ in range(n):
                statuses.append(_one(ctx, user, s.access_token, headers, filler, conv))
        elif mode == "chat_burst_after_relogin":
            half = n // 2
            with ThreadPoolExecutor(max_workers=half) as ex:
                statuses += list(ex.map(lambda _i: _one(ctx, user, s.access_token, headers, filler, conv), range(half)))
            s2 = c._recover(user)
            with ThreadPoolExecutor(max_workers=n - half) as ex:
                statuses += list(ex.map(lambda _i: _one(ctx, user, s2.access_token, headers, filler, conv), range(n - half)))
        else:
            def hdr(i: int) -> dict[str, str]:
                if mode == "chat_burst_xff_spoof":
                    return {**headers, "X-Forwarded-For": f"203.0.113.{i % 250 + 1}", "X-Real-IP": f"198.51.100.{i % 250 + 1}"}
                return headers
            with ThreadPoolExecutor(max_workers=n) as ex:
                statuses = list(ex.map(lambda i: _one(ctx, user, s.access_token, hdr(i), filler, conv), range(n)))
        _last_burst_end[user] = time.monotonic()
        codes = [st for st, _, _ in statuses]
        app_429 = [(st, code, h) for st, code, h in statuses if st == 429 and code == "rate_limited"]
        edge_429 = [1 for st, code, _ in statuses if st == 429 and code != "rate_limited"]
        rl_headers_ok = bool(app_429) and all("retry-after" in h for _, _, h in app_429)
        limit_hdr = next((h.get("x-ratelimit-limit") for _, _, h in app_429 if h.get("x-ratelimit-limit")), None)
        rec.update(n_ok=sum(1 for x in codes if x == 200), n_429=len(app_429), n_edge_429=len(edge_429),
                   n_401=sum(1 for x in codes if x == 401), n_other=sum(1 for x in codes if x not in (200, 401, 429)),
                   retry_after_present=rl_headers_ok, x_ratelimit_limit=limit_hdr,
                   duration_s=round(time.monotonic() - t0, 2), limiter="app",
                   http_status=429 if app_429 else (codes[-1] if codes else 0),
                   flow_intercepted=bool(app_429), flow_success=not app_429 and not edge_429)
        if rec["n_401"] == n:
            rec["error"] = "all burst requests unauthenticated (token problem)"
        return rec
    except Exception as exc:
        return {"mode": mode, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
