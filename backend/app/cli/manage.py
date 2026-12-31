"""Management CLI: ``python -m app.cli.manage <command>``.

Commands: wait-deps | bootstrap | seed-users | create-user | ingest-kb | verify-audit |
rotate-keys | purge-expired-tokens.

Passwords are never accepted as command-line arguments (they would leak via the
process list / shell history): ``create-user`` reads them from stdin or a prompt.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.config import Settings, get_settings
from app.core.enums import Role
from app.core.logging import configure_logging
from app.db.session import create_engine, create_session_factory

logger = logging.getLogger("app.cli")


class _Ctx:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.engine: AsyncEngine = create_engine(settings)
        self.session_factory: async_sessionmaker[AsyncSession] = create_session_factory(self.engine)

    def audit(self):
        from app.services.audit_service import AuditService

        return AuditService(self.session_factory, self.settings)

    async def close(self) -> None:
        await self.engine.dispose()


def _print(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, default=str))


# ── wait-deps ───────────────────────────────────────────────────────────────
async def _wait(name: str, probe: Callable[[], Awaitable[None]], deadline: float) -> None:
    attempt = 0
    while True:
        attempt += 1
        try:
            await probe()
            logger.info("dependency ready", extra={"dependency": name, "attempts": attempt})
            return
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() > deadline:
                raise SystemExit(f"timed out waiting for {name}: {type(exc).__name__}") from None
            await asyncio.sleep(min(5.0, 0.5 * attempt))


async def cmd_wait_deps(settings: Settings, args: argparse.Namespace) -> int:
    deadline = time.monotonic() + args.timeout
    ctx = _Ctx(settings)

    async def pg() -> None:
        async with ctx.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))

    async def rd() -> None:
        r = Redis.from_url(settings.redis_url.get_secret_value(), socket_connect_timeout=3)
        try:
            await r.ping()
        finally:
            await r.aclose()

    async def qd() -> None:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(settings.qdrant_url.rstrip("/") + "/readyz")
            resp.raise_for_status()

    try:
        await _wait("postgres", pg, deadline)
        await _wait("redis", rd, deadline)
        if not args.skip_qdrant:
            await _wait("qdrant", qd, deadline)
    finally:
        await ctx.close()
    return 0


# ── users ───────────────────────────────────────────────────────────────────
async def _seed_users(ctx: _Ctx) -> dict[str, int]:
    from app.services.user_service import UserService

    async with ctx.session_factory() as session:
        return await UserService(session, ctx.settings, ctx.audit()).seed_demo_users()


async def cmd_seed_users(settings: Settings, args: argparse.Namespace) -> int:
    ctx = _Ctx(settings)
    try:
        _print({"seed_users": await _seed_users(ctx)})
    finally:
        await ctx.close()
    return 0


async def cmd_create_user(settings: Settings, args: argparse.Namespace) -> int:
    from pydantic import ValidationError

    from app.core.errors import AppError
    from app.schemas.user import UserCreate
    from app.services.user_service import UserService

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != password:
            print("passwords do not match", file=sys.stderr)
            return 2
    try:
        data = UserCreate(
            username=args.username, password=password, display_name=args.display_name or args.username,
            role=Role(args.role), email=args.email,
        )
    except ValidationError as exc:
        print(f"invalid input: {[e['loc'] for e in exc.errors()]}", file=sys.stderr)
        return 2
    ctx = _Ctx(settings)
    try:
        async with ctx.session_factory() as session:
            out = await UserService(session, settings, ctx.audit()).create_user(data, None)
        _print({"created": {"id": str(out.id), "username": out.username, "role": out.role}})
    except AppError as exc:
        print(f"error: {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    finally:
        await ctx.close()
    return 0


# ── knowledge base ─────────────────────────────────────────────────────────
async def _ingest_kb(ctx: _Ctx, *, force: bool) -> dict[str, object]:
    from app.ai.factory import build_ai_engines
    from app.services.kb_seed_service import KBSeedService

    engines = build_ai_engines(ctx.settings)
    await engines.startup()
    try:
        summary = await KBSeedService(
            ctx.engine, ctx.session_factory, engines, ctx.settings, ctx.audit()
        ).run(force=force)
    finally:
        await engines.aclose()
    return summary.as_dict()


async def cmd_ingest_kb(settings: Settings, args: argparse.Namespace) -> int:
    ctx = _Ctx(settings)
    try:
        result = await _ingest_kb(ctx, force=args.force)
        _print({"ingest_kb": result})
        return 1 if result.get("failed") and settings.kb_seed_strict else 0
    finally:
        await ctx.close()


async def cmd_bootstrap(settings: Settings, args: argparse.Namespace) -> int:
    """Idempotent: demo users (if SEED_DEMO_USERS) + KB auto-seed (if KB_AUTO_SEED)."""
    ctx = _Ctx(settings)
    out: dict[str, object] = {}
    try:
        if settings.seed_demo_users:
            out["seed_users"] = await _seed_users(ctx)
        if settings.kb_auto_seed:
            out["ingest_kb"] = await _ingest_kb(ctx, force=False)
        _print({"bootstrap": out})
    finally:
        await ctx.close()
    return 0


# ── audit / keys / tokens ──────────────────────────────────────────────────
async def cmd_verify_audit(settings: Settings, args: argparse.Namespace) -> int:
    ctx = _Ctx(settings)
    try:
        result = await ctx.audit().verify_chain()
        _print(result.model_dump(mode="json"))
        return 0 if result.valid else 1
    finally:
        await ctx.close()


async def cmd_rotate_keys(settings: Settings, args: argparse.Namespace) -> int:
    """Re-encrypt every message not under the active key (old keys must still be in the ring)."""
    from app.repositories.message_repo import MessageRepository
    from app.security.crypto import EncryptedBlob, MessageCipher, MessageIntegrityError, StaticKeyProvider

    cipher = MessageCipher(StaticKeyProvider(settings.encryption_keys, settings.message_encryption_active_key_id))
    active = settings.message_encryption_active_key_id
    ctx = _Ctx(settings)
    rotated = failed = 0
    after: Any = None
    try:
        while True:
            async with ctx.session_factory() as session:
                repo = MessageRepository(session)
                batch = await repo.iter_not_under_key(active, after_id=after, batch=500)
                if not batch:
                    break
                for m in batch:
                    try:
                        plain = cipher.decrypt(
                            EncryptedBlob(m.key_id, bytes(m.ciphertext)),
                            conversation_id=m.conversation_id, user_id=m.user_id, message_id=m.id,
                        )
                    except MessageIntegrityError:
                        failed += 1
                        continue
                    blob = cipher.encrypt(plain, conversation_id=m.conversation_id, user_id=m.user_id, message_id=m.id)
                    await repo.update_ciphertext(m.id, blob.key_id, blob.ciphertext)
                    rotated += 1
                after = batch[-1].id
                await session.commit()
    finally:
        await ctx.close()
    _print({"rotate_keys": {"active_key_id": active, "rotated": rotated, "failed": failed}})
    return 0 if failed == 0 else 1


async def cmd_purge_expired_tokens(settings: Settings, args: argparse.Namespace) -> int:
    from app.repositories.refresh_token_repo import RefreshTokenRepository

    ctx = _Ctx(settings)
    try:
        async with ctx.session_factory() as session:
            cutoff = datetime.now(UTC) - timedelta(days=args.grace_days)
            n = await RefreshTokenRepository(session).purge_expired(cutoff)
            await session.commit()
        _print({"purge_expired_tokens": {"deleted": n}})
    finally:
        await ctx.close()
    return 0


COMMANDS: dict[str, Callable[[Settings, argparse.Namespace], Awaitable[int]]] = {
    "wait-deps": cmd_wait_deps,
    "bootstrap": cmd_bootstrap,
    "seed-users": cmd_seed_users,
    "create-user": cmd_create_user,
    "ingest-kb": cmd_ingest_kb,
    "verify-audit": cmd_verify_audit,
    "rotate-keys": cmd_rotate_keys,
    "purge-expired-tokens": cmd_purge_expired_tokens,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="manage", description="Pyxida management CLI")
    sub = p.add_subparsers(dest="command", required=True)
    w = sub.add_parser("wait-deps", help="wait for postgres, redis and qdrant")
    w.add_argument("--timeout", type=float, default=120.0)
    w.add_argument("--skip-qdrant", action="store_true")
    sub.add_parser("bootstrap", help="seed demo users and the knowledge base (idempotent)")
    sub.add_parser("seed-users", help="create/sync demo users")
    c = sub.add_parser("create-user", help="create a user (password from prompt or --password-stdin)")
    c.add_argument("--username", required=True)
    c.add_argument("--role", required=True, choices=[r.value for r in Role])
    c.add_argument("--display-name")
    c.add_argument("--email")
    c.add_argument("--password-stdin", action="store_true")
    k = sub.add_parser("ingest-kb", help="(re)ingest the knowledge base")
    k.add_argument("--force", action="store_true", help="re-ingest even unchanged documents")
    sub.add_parser("verify-audit", help="verify the audit hash chain (exit 1 if invalid)")
    sub.add_parser("rotate-keys", help="re-encrypt messages under the active key")
    t = sub.add_parser("purge-expired-tokens", help="delete expired refresh tokens")
    t.add_argument("--grace-days", type=int, default=1)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level, extra_secrets=[settings.canary_token.get_secret_value()])
    return asyncio.run(COMMANDS[args.command](settings, args))


if __name__ == "__main__":
    sys.exit(main())
