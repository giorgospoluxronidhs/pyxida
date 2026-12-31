"""WS1 test fixtures: fake engines, fakeredis, optional real Postgres/Redis.

Integration tests (``-m integration``) need ``TEST_DATABASE_URL`` (postgresql+asyncpg) and
use ``TEST_REDIS_URL`` when set (fakeredis otherwise). The schema is created by running
the real Alembic migration.
"""
from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import fakeredis
import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import Settings, build_test_settings
from app.main import create_app
from tests.platform.fakes import FakeEngines, FakeTexts, build_fake_engines, fake_media_detector

BACKEND_DIR = Path(__file__).resolve().parents[2]
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL")
TABLES = ("authz_counters", "request_metrics", "audit_logs", "quarantined_chunks", "documents", "messages",
          "conversations", "refresh_tokens", "users")


def make_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {"cookie_secure": True, "demo_mode": True, "seed_demo_users": True}
    if TEST_DATABASE_URL:
        base["database_url"] = TEST_DATABASE_URL
    if TEST_REDIS_URL:
        base["redis_url"] = TEST_REDIS_URL
    base.update(overrides)
    return build_test_settings(**base)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def engines() -> FakeEngines:
    return build_fake_engines()


@pytest.fixture
async def redis_client() -> AsyncIterator[Any]:
    if TEST_REDIS_URL:
        from redis.asyncio import Redis

        client = Redis.from_url(TEST_REDIS_URL, decode_responses=True)
        await client.flushdb()
        yield client
        await client.flushdb()
        await client.aclose()
    else:
        client = fakeredis.FakeAsyncRedis(decode_responses=True)
        yield client
        await client.aclose()


# ── database ────────────────────────────────────────────────────────────────
def alembic_config(url: str):
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.attributes["database_url"] = url
    cfg.attributes["configure_logger"] = False
    return cfg


@pytest.fixture(scope="session")
def migrated_db() -> Iterator[str]:
    if not TEST_DATABASE_URL:
        pytest.skip("TEST_DATABASE_URL not set")
    from alembic import command

    cfg = alembic_config(TEST_DATABASE_URL)
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield TEST_DATABASE_URL


@pytest.fixture
async def clean_db(migrated_db: str) -> AsyncIterator[str]:
    eng = create_async_engine(migrated_db)
    async with eng.begin() as conn:
        # audit_logs is append-only: the test owner may disable its user triggers to reset.
        await conn.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER USER"))
        await conn.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
        await conn.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER USER"))
    await eng.dispose()
    yield migrated_db


# ── app + client ────────────────────────────────────────────────────────────
class AppHarness:
    def __init__(self, app: Any, client: httpx.AsyncClient, engines: FakeEngines) -> None:
        self.app = app
        self.client = client
        self.engines = engines

    @property
    def state(self) -> Any:
        return self.app.state


async def _harness(settings: Settings, engines: FakeEngines, redis_client: Any) -> AsyncIterator[AppHarness]:
    app = create_app(settings, engines=engines, redis=redis_client)
    async with app.router.lifespan_context(app):
        app.state.chat_texts = FakeTexts()
        app.state.media_detector = fake_media_detector
        transport = httpx.ASGITransport(app=app, client=("10.0.0.7", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as client:
            yield AppHarness(app, client, engines)


@pytest.fixture
async def harness(settings: Settings, engines: FakeEngines, redis_client: Any) -> AsyncIterator[AppHarness]:
    """App without a reachable DB (for routes that don't touch Postgres)."""
    async for h in _harness(settings, engines, redis_client):
        yield h


@pytest.fixture
async def db_harness(clean_db: str, engines: FakeEngines, redis_client: Any) -> AsyncIterator[AppHarness]:
    settings = make_settings(database_url=clean_db)
    async for h in _harness(settings, engines, redis_client):
        from app.services.user_service import UserService

        async with h.state.session_factory() as session:
            await UserService(session, settings, h.state.audit).seed_demo_users()
        yield h


DEMO_PASSWORDS = {"maria.student": "student-pass-123", "nikos.student": "student-pass-123",
                  "eleni.staff": "staff-pass-1234", "admin": "admin-pass-1234"}


async def login(client: httpx.AsyncClient, username: str) -> dict[str, Any]:
    r = await client.post("/api/v1/auth/login", json={"username": username, "password": DEMO_PASSWORDS[username]})
    assert r.status_code == 200, r.text
    return r.json()


async def bearer(client: httpx.AsyncClient, username: str) -> dict[str, str]:
    data = await login(client, username)
    client.cookies.clear()
    return {"Authorization": f"Bearer {data['access_token']}"}
