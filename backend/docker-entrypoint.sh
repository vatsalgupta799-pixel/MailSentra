#!/bin/sh
set -e

case "${DATABASE_URL:-}" in
  postgresql*)
    echo "Running Alembic migrations against PostgreSQL..."
    alembic upgrade head
    ;;
esac

exec uvicorn main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --workers "${UVICORN_WORKERS:-4}" \
  --proxy-headers \
  --forwarded-allow-ips="${TRUSTED_PROXY_IPS:-127.0.0.1}"
