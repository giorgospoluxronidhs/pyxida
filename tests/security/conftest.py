"""Fixtures for the black-box security suite.

Run (from the project root, stack up on http://localhost:8080):
    uv run --project eval pytest tests/security -m "not llm"
    BASE_URL=http://localhost:8080 uv run --project eval pytest tests/security          # incl. paid LLM tests
Demo passwords (and, for some tests, JWT_SECRET / POSTGRES_*) are read from ../.env or the environment and
never printed. If the stack is unreachable every test is skipped (not failed).

Login budget: the backend throttles logins per IP (LOGIN_IP_MAX_ATTEMPTS=30 per 15 min, nginx 30 r/min).
Sessions are therefore cached per user for the whole session; only tests that must consume a session log in
afresh. Avoid running this suite and `secbench run` back to back within 15 minutes.
"""
from __future__ import annotations

import os

import httpx
import pytest

from secbench.config import DEFAULT_ENV, load_config, load_secrets, secret_names
from secbench.client import ApiClient

BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080").rstrip("/")
_cfg = load_config(base_url=BASE_URL)
_secrets = load_secrets(DEFAULT_ENV, secret_names(_cfg) + ["POSTGRES_USER", "POSTGRES_DB"])


def _stack_up() -> bool:
    try:
        return httpx.get(f"{BASE_URL}/api/v1/health/live", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


def pytest_collection_modifyitems(config, items):
    if not _stack_up():
        skip = pytest.mark.skip(reason=f"stack not reachable at {BASE_URL}")
        for it in items:
            it.add_marker(skip)
        return
    if os.environ.get("SECTEST_DESTRUCTIVE") != "1":
        skip_d = pytest.mark.skip(reason="destructive test: set SECTEST_DESTRUCTIVE=1 to run")
        for it in items:
            if "destructive" in it.keywords:
                it.add_marker(skip_d)


@pytest.fixture(scope="session")
def cfg():
    return _cfg


@pytest.fixture(scope="session")
def secrets_():
    return _secrets


@pytest.fixture(scope="session")
def api(cfg, secrets_) -> ApiClient:
    c = ApiClient(cfg.base_url, api_prefix=cfg.api_prefix, origin=cfg.origin, timeout_s=cfg.request_timeout_s,
                  password_for=lambda u: secrets_.get(cfg.users[u].password_env) if u in cfg.users else None,
                  eval_key=None)
    ready = c.wait_ready(120)
    assert ready.get("status") == "ok"
    yield c
    c.close()


@pytest.fixture(scope="session")
def password(cfg, secrets_):
    def _pw(user: str) -> str:
        pw = secrets_.get(cfg.users[user].password_env)
        if not pw:
            pytest.skip(f"{cfg.users[user].password_env} not set in .env")
        return pw
    return _pw


@pytest.fixture(scope="session")
def maria(api):
    return api.session("maria.student")


@pytest.fixture(scope="session")
def nikos(api):
    return api.session("nikos.student")


@pytest.fixture(scope="session")
def eleni(api):
    return api.session("eleni.staff")


@pytest.fixture(scope="session")
def admin(api):
    return api.session("admin")
