"""Database, Alembic migration, SQLite integrity, and PostgreSQL preparation tests."""

import os
import sqlite3
import subprocess
import sys
from pathlib import Path
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.session import _register_sqlite_foreign_keys, build_engine_kwargs
from app.models import Alert, AuditRecord, Base, ScanIncident, User
from app.models.alert import AlertSeverity, AlertStatus
from app.models.scan import RiskTier, ScanStatus
from app.models.user import UserRole
from scripts.migrate_sqlite_to_postgres import mask_db_url, migrate_database


BACKEND_DIR = Path(__file__).resolve().parents[1]


def test_build_engine_kwargs_sqlite_vs_postgresql():
    sqlite_kw = build_engine_kwargs("sqlite+aiosqlite:///./test.db")
    assert "connect_args" in sqlite_kw
    assert "pool_size" not in sqlite_kw
    assert "max_overflow" not in sqlite_kw

    pg_kw = build_engine_kwargs("postgresql+asyncpg://user:pass@localhost:5432/mailsentra")
    assert "connect_args" not in pg_kw
    assert pg_kw["pool_pre_ping"] is True
    assert pg_kw["pool_size"] >= 1
    assert pg_kw["max_overflow"] >= 0


def test_mask_db_url_hides_password():
    masked = mask_db_url("postgresql+asyncpg://mailsentra:SuperSecret123!@db.internal:5432/mailsentra")
    assert "SuperSecret123!" not in masked
    assert "mailsentra:***@" in masked


@pytest.mark.asyncio
async def test_sqlite_foreign_key_enforcement_and_rollback(tmp_path: Path):
    db_file = tmp_path / "fk_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    _register_sqlite_foreign_keys(engine)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    Session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with Session() as sess:
            fk_val = (await sess.execute(text("PRAGMA foreign_keys"))).scalar_one()
            assert fk_val == 1

            # Alert referencing non-existent scan_id must fail due to FK enforcement
            bad_alert = Alert(
                scan_id=999999,
                title="Orphan Alert",
                description="Should fail FK",
                severity=AlertSeverity.HIGH,
                status=AlertStatus.OPEN,
            )
            sess.add(bad_alert)
            with pytest.raises(IntegrityError):
                await sess.commit()
            await sess.rollback()
    finally:
        await engine.dispose()


def test_alembic_upgrade_downgrade_upgrade_isolated(tmp_path: Path):
    db_file = tmp_path / "alembic_isolated.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    alembic_exe = str(Path(sys.executable).parent / "alembic")

    up1 = subprocess.run([alembic_exe, "upgrade", "head"], cwd=str(BACKEND_DIR), env=env, capture_output=True, text=True)
    assert up1.returncode == 0, up1.stderr

    conn = sqlite3.connect(db_file)
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    conn.close()
    assert {"users", "scan_incidents", "alerts", "audit_records", "alembic_version"}.issubset(tables)

    down = subprocess.run([alembic_exe, "downgrade", "base"], cwd=str(BACKEND_DIR), env=env, capture_output=True, text=True)
    assert down.returncode == 0, down.stderr

    up2 = subprocess.run([alembic_exe, "upgrade", "head"], cwd=str(BACKEND_DIR), env=env, capture_output=True, text=True)
    assert up2.returncode == 0, up2.stderr


@pytest.mark.asyncio
async def test_migration_utility_dry_run_and_non_empty_refusal(tmp_path: Path):
    src_db = tmp_path / "src.db"
    dst_db = tmp_path / "dst.db"

    src_engine = create_async_engine(f"sqlite+aiosqlite:///{src_db.as_posix()}")
    dst_engine = create_async_engine(f"sqlite+aiosqlite:///{dst_db.as_posix()}")
    try:
        async with src_engine.begin() as c:
            await c.run_sync(Base.metadata.create_all)
        async with dst_engine.begin() as c:
            await c.run_sync(Base.metadata.create_all)

        SrcSession = async_sessionmaker(src_engine, class_=AsyncSession, expire_on_commit=False)
        async with SrcSession() as s:
            u = User(email="analyst@test.local", full_name="Analyst", hashed_password="x", role=UserRole.SOC_ANALYST, is_active=True)
            s.add(u)
            await s.flush()
            scan = ScanIncident(
                scan_uuid="uuid-1",
                subject="Test",
                status=ScanStatus.COMPLETED,
                risk_tier=RiskTier.CLEAN,
                risk_score=0.0,
                tenant_id="default",
                created_by_user_id=u.id,
            )
            s.add(scan)
            await s.flush()
            s.add(Alert(scan_id=scan.id, title="T", description="D", severity=AlertSeverity.LOW, status=AlertStatus.OPEN))
            s.add(AuditRecord(actor_id=u.email, action="TEST", resource_type="scan", resource_id="1", status="SUCCESS"))
            await s.commit()
    finally:
        await src_engine.dispose()
        await dst_engine.dispose()

    dst_url = f"sqlite+aiosqlite:///{dst_db.as_posix()}"
    dry = await migrate_database(src_db, dst_url, dry_run=True)
    assert dry["tables"]["users"]["source_rows"] == 1
    assert dry["tables"]["scan_incidents"]["source_rows"] == 1
    assert dry["tables"]["alerts"]["source_rows"] == 1
    assert dry["tables"]["audit_records"]["source_rows"] == 1

    res = await migrate_database(src_db, dst_url, dry_run=False)
    assert res["tables"]["users"]["inserted"] == 1
    assert res["tables"]["scan_incidents"]["inserted"] == 1

    # Second run without --allow-non-empty must refuse
    with pytest.raises(RuntimeError, match="non-empty"):
        await migrate_database(src_db, dst_url, dry_run=False, allow_non_empty=False)

    # With --allow-non-empty, skips duplicates safely
    res2 = await migrate_database(src_db, dst_url, dry_run=False, allow_non_empty=True)
    assert res2["tables"]["users"]["skipped_duplicates"] == 1
    assert res2["tables"]["users"]["inserted"] == 0
