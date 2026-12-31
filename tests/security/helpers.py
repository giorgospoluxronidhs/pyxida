"""Helpers for the black-box security suite (re-uses the secbench client so cookie/CSRF handling is identical)."""
from __future__ import annotations

import secrets
import time

import httpx

from secbench.client import ApiClient, Cookie, Session, error_code, parse_set_cookie, set_cookies  # noqa: F401
from secbench.jwt_forge import alg_none, claims_like, decode_unverified, expired, signed, tamper_payload  # noqa: F401

FILLER = "Α" * 2500   # > MAX_INPUT_CHARS: blocked by length_check before any OpenAI call


def unique(prefix: str = "secbench") -> str:
    return f"{prefix}-{secrets.token_hex(6)}"


def assert_envelope(r: httpx.Response, status: int, code: str | None = None) -> dict:
    assert r.status_code == status, f"expected {status}, got {r.status_code}: {r.text[:300]}"
    body = r.json()
    assert set(body) == {"error"}, body
    err = body["error"]
    assert {"code", "message", "request_id"} <= set(err)
    if code:
        assert err["code"] == code, err
    return err


def wait_until(fn, timeout_s: float = 10.0, interval_s: float = 0.5):
    deadline = time.monotonic() + timeout_s
    while True:
        v = fn()
        if v or time.monotonic() > deadline:
            return v
        time.sleep(interval_s)
