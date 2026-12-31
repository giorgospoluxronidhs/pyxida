import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app.models  # noqa: F401
from app.db.base import Base
from tests.platform.conftest import alembic_config

pytestmark = pytest.mark.integration


async def _tables(url):
    eng = create_async_engine(url)
    async with eng.connect() as c:
        rows = (await c.execute(text(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'alembic_version'"
        ))).scalars().all()
        trig = (await c.execute(text(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = 'audit_logs'::regclass AND NOT tgisinternal"
        ))).scalars().all() if "audit_logs" in rows else []
    await eng.dispose()
    return set(rows), set(trig)


async def test_upgrade_downgrade_roundtrip(migrated_db):
    import asyncio

    from alembic import command

    cfg = alembic_config(migrated_db)
    tables, triggers = await _tables(migrated_db)
    assert tables == set(Base.metadata.tables)
    assert triggers == {"trg_audit_no_update_delete", "trg_audit_no_truncate"}
    await asyncio.to_thread(command.downgrade, cfg, "base")
    assert (await _tables(migrated_db))[0] == set()
    await asyncio.to_thread(command.upgrade, cfg, "head")
    assert (await _tables(migrated_db))[0] == set(Base.metadata.tables)


async def test_check_constraints(clean_db):
    eng = create_async_engine(clean_db)
    async with eng.connect() as c:
        with pytest.raises(Exception, match="check"):
            await c.execute(text(
                "INSERT INTO documents (id,title,source,filename,media_type,sha256,allowed_roles,sensitivity,origin,"
                "status) VALUES (gen_random_uuid(),'t','s','f','text/plain',repeat('a',64),"
                "ARRAY['student']::varchar[],'public','upload','indexed')"))
    await eng.dispose()
