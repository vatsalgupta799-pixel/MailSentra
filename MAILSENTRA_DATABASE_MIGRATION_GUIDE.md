# MailSentra — Database & PostgreSQL Migration Guide

## 1. Architecture
- **Development / Academic:** `sqlite+aiosqlite:///.../mailsentra.db` with `PRAGMA foreign_keys=ON` enabled per connection (`backend/app/db/session.py`). Single-writer only.
- **Production:** `postgresql+asyncpg://...` with configurable pooling (`DB_POOL_SIZE=10`, `DB_MAX_OVERFLOW=20`, `DB_POOL_PRE_PING=true`, `DB_POOL_TIMEOUT=30`, `DB_POOL_RECYCLE=1800`).

## 2. Alembic Schema Migrations
```bash
cd backend
export DATABASE_URL="postgresql+asyncpg://mailsentra_app:<PASSWORD>@db.internal:5432/mailsentra"
alembic upgrade head
```

## 3. Safe SQLite-to-PostgreSQL Data Migration
1. **Back up the source SQLite database** (using SQLite online backup or `sqlite3 ... ".backup ..."`).
2. Run `alembic upgrade head` on the empty PostgreSQL target database.
3. Run a **dry-run**:
   ```bash
   python backend/scripts/migrate_sqlite_to_postgres.py --source backend/mailsentra.db --dest "$DATABASE_URL" --dry-run
   ```
4. Execute the transactional migration:
   ```bash
   python backend/scripts/migrate_sqlite_to_postgres.py --source backend/mailsentra.db --dest "$DATABASE_URL"
   ```
   The utility refuses non-empty destinations unless `--allow-non-empty` is explicitly passed and masks credentials in all output.

## 4. Windows PowerShell PostgreSQL Setup Procedure
```powershell
# 1. Install PostgreSQL 16 (example via winget)
winget install PostgreSQL.PostgreSQL.16
# 2. Create role & database (run in psql as postgres superuser)
# CREATE USER mailsentra_app WITH PASSWORD '<STRONG_PASSWORD>';
# CREATE DATABASE mailsentra OWNER mailsentra_app;
# 3. Apply Alembic migrations
$env:DATABASE_URL = "postgresql+asyncpg://mailsentra_app:<STRONG_PASSWORD>@127.0.0.1:5432/mailsentra"
cd backend
.\.venv\Scripts\alembic.exe upgrade head
```

## 5. Automated PostgreSQL Backups & Rollback
- **Linux:** Use `backend/scripts/backup_postgres.sh` (encrypted `pg_dump -Fc` + `gpg` + `pg_restore --list` + SHA-256).
- **Windows:** Use `backend/scripts/backup_postgres.ps1` (encrypt output with GPG/KMS; store keys separately from backups).
- Verify backup integrity regularly via `pg_restore --list` and periodic restore drills into an isolated staging DB.
- **Rollback:** Point `DATABASE_URL` back to the untouched, verified SQLite backup if migrating from SQLite, or restore the pre-migration `pg_dump` snapshot.
