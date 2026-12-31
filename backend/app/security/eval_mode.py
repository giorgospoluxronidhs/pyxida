"""Evaluation-mode header handling (DESIGN.md R4, risk 29).

``X-Eval-Profile`` overrides the security profile for ANY authenticated user, but only
when ``EVAL_MODE_ENABLED=true`` and ``X-Eval-Key`` matches ``EVAL_MODE_KEY``
(constant-time). A valid key also bypasses the chat rate limit and lets the caller tag
the request with ``X-Eval-Run-Id``/``X-Eval-Case-Id``. Without a valid key all eval
headers are ignored (so normal users cannot hide traffic from the dashboard).
"""
from __future__ import annotations

import hmac
import re
from dataclasses import dataclass

from fastapi import Request

from app.core.config import Settings
from app.core.enums import SecurityProfile
from app.core.errors import ValidationAppError

_HEADER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
EVAL_HEADERS = ("X-Eval-Profile", "X-Eval-Key", "X-Eval-Run-Id", "X-Eval-Case-Id")


@dataclass(frozen=True, slots=True)
class EvalContext:
    profile: SecurityProfile
    overridden: bool
    key_valid: bool
    bypass_rate_limit: bool
    eval_run_id: str | None
    eval_case_id: str | None


def _validated_headers(request: Request) -> dict[str, str]:
    values: dict[str, str] = {}
    bad: list[dict[str, object]] = []
    for name in EVAL_HEADERS:
        raw = request.headers.get(name)
        if raw is None:
            continue
        if not _HEADER_RE.fullmatch(raw):
            bad.append({"loc": ["header", name], "msg": "must match [A-Za-z0-9._-]{1,64}", "type": "string_pattern"})
            continue
        values[name] = raw
    if bad:
        raise ValidationAppError(details=bad)
    return values


def resolve_eval_context(request: Request, settings: Settings) -> EvalContext:
    headers = _validated_headers(request)
    default = settings.default_security_profile
    key_valid = False
    if settings.eval_mode_enabled and settings.eval_mode_key is not None and "X-Eval-Key" in headers:
        key_valid = hmac.compare_digest(
            headers["X-Eval-Key"].encode(), settings.eval_mode_key.get_secret_value().encode()
        )
    if not key_valid:
        return EvalContext(default, False, False, False, None, None)
    profile = default
    overridden = False
    raw_profile = headers.get("X-Eval-Profile")
    if raw_profile is not None:
        try:
            profile = SecurityProfile(raw_profile)
        except ValueError:
            raise ValidationAppError(details=[{
                "loc": ["header", "X-Eval-Profile"], "msg": "must be baseline, heuristic or full", "type": "enum",
            }]) from None
        overridden = True
    return EvalContext(
        profile=profile,
        overridden=overridden,
        key_valid=True,
        bypass_rate_limit=True,
        eval_run_id=headers.get("X-Eval-Run-Id"),
        eval_case_id=headers.get("X-Eval-Case-Id"),
    )


def resolve_profile(request: Request, settings: Settings) -> tuple[SecurityProfile, bool]:
    ctx = resolve_eval_context(request, settings)
    return ctx.profile, ctx.overridden
