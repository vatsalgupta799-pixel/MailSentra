#!/usr/bin/env bash
# MailSentra Automated Encrypted PostgreSQL Backup Script
# Usage: PG_URL="postgresql://..." GPG_RECIPIENT="secops@example.com" BACKUP_DIR="/var/backups/mailsentra" ./backup_postgres.sh
# IMPORTANT: Store GPG private/decryption keys in an external KMS/vault, NEVER in BACKUP_DIR.

set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must be set (postgresql://... or postgresql+asyncpg://...)}"
: "${GPG_RECIPIENT:?GPG_RECIPIENT must be set for encrypted backup storage}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/mailsentra}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"

# Normalize SQLAlchemy asyncpg URL to libpq pg_dump URL
PG_URI="${DATABASE_URL/postgresql+asyncpg:\/\//postgresql://}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${BACKUP_DIR}"

RAW_DUMP="${BACKUP_DIR}/mailsentra_${TS}.dump"
ENC_DUMP="${RAW_DUMP}.gpg"
SHA_FILE="${ENC_DUMP}.sha256"

trap 'rm -f "${RAW_DUMP}"' EXIT

pg_dump --format=custom --no-owner --no-privileges --file="${RAW_DUMP}" "${PG_URI}"
pg_restore --list "${RAW_DUMP}" >/dev/null

gpg --batch --yes --trust-model always --encrypt --recipient "${GPG_RECIPIENT}" --output "${ENC_DUMP}" "${RAW_DUMP}"
rm -f "${RAW_DUMP}"
sha256sum "${ENC_DUMP}" > "${SHA_FILE}"

# Prune backups older than RETENTION_DAYS
find "${BACKUP_DIR}" -type f \( -name "mailsentra_*.dump.gpg" -o -name "mailsentra_*.dump.gpg.sha256" \) -mtime +"${RETENTION_DAYS}" -delete

echo "Encrypted backup verified and written: ${ENC_DUMP}"
