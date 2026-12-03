"""Safe SQLite-to-PostgreSQL data migration utility for MailSentra.

Features:
- Explicit --source (SQLite) and --dest (PostgreSQL/SQLAlchemy async URL) arguments.
- --dry-run mode that validates source integrity, schema, and row counts without writing.
- Refuses to write into a non-empty destination unless --allow-non-empty is explicitly set.
- Transactional destination writes with automatic rollback on failure.
- Masks credentials in all console output and reports.
- Never modifies or deletes the source database.
"""

import argparse
import asyncio
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models import Alert, AuditRecord, Base, ScanIncident, User  # noqa: E402

ORDERED_MODELS = [
    ("users", User),
    ("scan_incidents", ScanIncident),
    ("alerts", Alert),
    ("audit_records", AuditRecord),
]


def mask_db_url(url: str) -> str:
    """Redacts credentials from a database URL before logging or printing."""
    return re.sub(r"://([^:@/]+):([^@/]+)@", r"://\1:***@", url)


def check_sqlite_integrity(sqlite_path: Path) -> Tuple[bool, str]:
    """Runs SQLite PRAGMA integrity_check in read-only mode."""
    if not sqlite_path.exists():
        return False, f"Source SQLite database not found: {sqlite_path}"
    conn = sqlite3.connect(f"file:{sqlite_path.as_posix()}?mode=ro", uri=True)
    try:
        res = conn.execute("PRAGMA integrity_check").fetchone()
        status = res[0] if res else "unknown"
        return status.lower() == "ok", status
    finally:
        conn.close()


def _sqlite_url_from_path(path: Path) -> str:
    return f"sqlite+aiosqlite:///{path.resolve().as_posix()}"


async def migrate_database(
    source_path: Path,
    dest_url: str,
    dry_run: bool = False,
    allow_non_empty: bool = False,
) -> Dict[str, Any]:
    """Executes or dry-runs a safe migration from SQLite to the target database."""
    ok, integrity_msg = check_sqlite_integrity(source_path)
    if not ok:
        raise RuntimeError(f"Source SQLite integrity check failed: {integrity_msg}")

    src_url = _sqlite_url_from_path(source_path)
    src_engine = create_async_engine(src_url, connect_args={"check_same_thread": False})
    dest_kwargs: Dict[str, Any] = {}
    if "sqlite" in dest_url.lower():
        dest_kwargs["connect_args"] = {"check_same_thread": False}
    else:
        dest_kwargs["pool_pre_ping"] = True
    dest_engine = create_async_engine(dest_url, **dest_kwargs)

    report: Dict[str, Any] = {
        "source": str(source_path),
        "destination": mask_db_url(dest_url),
        "source_integrity": integrity_msg,
        "dry_run": dry_run,
        "tables": {},
    }

    try:
        SrcSession = async_sessionmaker(src_engine, class_=AsyncSession, expire_on_commit=False)
        DestSession = async_sessionmaker(dest_engine, class_=AsyncSession, expire_on_commit=False)

        async with SrcSession() as src_sess, DestSession() as dest_sess:
            # Verify destination tables exist and check emptiness
            for table_name, model in ORDERED_MODELS:
                src_count = (await src_sess.execute(select(func.count()).select_from(model))).scalar_one()
                dest_count = (await dest_sess.execute(select(func.count()).select_from(model))).scalar_one()
                report["tables"][table_name] = {
                    "source_rows": src_count,
                    "dest_rows_before": dest_count,
                    "inserted": 0,
                    "skipped_duplicates": 0,
                }
                if not dry_run and dest_count > 0 and not allow_non_empty:
                    raise RuntimeError(
                        f"Destination table '{table_name}' is non-empty ({dest_count} rows). "
                        "Refusing migration without explicit --allow-non-empty."
                    )

            if dry_run:
                return report

            # Transactional write into destination (autobegun by SQLAlchemy 2.0 session)
            try:
                for table_name, model in ORDERED_MODELS:
                    rows = (await src_sess.execute(select(model).order_by(model.id.asc()))).scalars().all()
                    existing_ids = set(
                        (await dest_sess.execute(select(model.id))).scalars().all()
                    )
                    cols = [c.name for c in model.__table__.columns]
                    inserted = 0
                    skipped = 0
                    for row in rows:
                        if row.id in existing_ids:
                            skipped += 1
                            continue
                        payload = {col: getattr(row, col) for col in cols}
                        dest_sess.add(model(**payload))
                        inserted += 1
                    report["tables"][table_name]["inserted"] = inserted
                    report["tables"][table_name]["skipped_duplicates"] = skipped

                # Reset PostgreSQL serial sequences if migrating to PostgreSQL
                if "postgresql" in dest_url.lower():
                    for table_name, _ in ORDERED_MODELS:
                        await dest_sess.execute(
                            text(
                                f"SELECT setval(pg_get_serial_sequence('{table_name}', 'id'), "
                                f"COALESCE((SELECT MAX(id) FROM {table_name}), 1), true)"
                            )
                        )
                await dest_sess.commit()
            except Exception:
                await dest_sess.rollback()
                raise
        return report
    finally:
        await src_engine.dispose()
        await dest_engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="MailSentra Safe SQLite-to-PostgreSQL Migration Utility")
    parser.add_argument("--source", required=True, help="Path to source SQLite database file")
    parser.add_argument("--dest", required=True, help="Destination SQLAlchemy async URL (e.g. postgresql+asyncpg://...)")
    parser.add_argument("--dry-run", action="store_true", help="Validate source/dest and report counts without writing")
    parser.add_argument("--allow-non-empty", action="store_true", help="Allow migrating into non-empty destination (skips duplicate IDs)")
    args = parser.parse_args()

    result = asyncio.run(
        migrate_database(
            source_path=Path(args.source),
            dest_url=args.dest,
            dry_run=args.dry_run,
            allow_non_empty=args.allow_non_empty,
        )
    )
    print(f"Migration {'DRY-RUN' if result['dry_run'] else 'COMPLETE'} -> {result['destination']}")
    print(f"Source Integrity: {result['source_integrity']}")
    for tbl, info in result["tables"].items():
        print(
            f"  {tbl}: source={info['source_rows']}, dest_before={info['dest_rows_before']}, "
            f"inserted={info['inserted']}, skipped_duplicates={info['skipped_duplicates']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
