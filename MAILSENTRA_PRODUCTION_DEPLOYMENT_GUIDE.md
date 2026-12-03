# MailSentra — Production Deployment Guide

## 1. Prerequisites
- Linux host or container orchestrator with Python 3.12+ and Node.js 20+ (for building `frontend/dist`).
- PostgreSQL 15+ database instance (for multi-worker production).
- Nginx reverse proxy with valid TLS certificates (see `deploy/nginx/mailsentra.conf`).
- Copy `.env.example` to `.env` and populate all secrets from your secrets manager.

## 2. Build Frontend
```bash
cd frontend
npm ci
npm run build
```
Serve `frontend/dist` via Nginx (see `deploy/nginx/mailsentra.conf`).

## 3. Initialize Backend & Database
```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
```

## 4. Provision Initial Administrator
Set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` (`>= 12` chars, non-default) in `.env` for first boot, or use `backend/scripts/create_admin.py`. Unset bootstrap credentials after first-run provisioning.

## 5. Start Backend Service (Bound to Loopback Behind Nginx)
**Linux:**
```bash
uvicorn main:app --host 127.0.0.1 --port 8000 --workers 4 --proxy-headers --forwarded-allow-ips="127.0.0.1"
```
**Windows (PowerShell):**
```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips="127.0.0.1"
```

## 6. Docker Compose Production Stack (`docker-compose.prod.yml`)
A full multi-container production stack is provided at `docker-compose.prod.yml` (`postgres:16-alpine`, `backend` with automatic `alembic upgrade head`, `nginx` serving `frontend/dist` + `/api/` proxy, `prometheus`, and loopback-bound `grafana`):
```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, SECRET_KEY, INGESTION_API_KEY, ALLOWED_ORIGINS, GRAFANA_ADMIN_PASSWORD in .env
docker compose -f docker-compose.prod.yml up -d --build
```

## 7. TLS & Monitoring
- Provision TLS certificates (e.g., Let's Encrypt or internal PKI) at the paths referenced in `deploy/nginx/mailsentra.conf` (or mount at `./deploy/certs:/etc/nginx/certs:ro` in `docker-compose.prod.yml`).
- Configure structured log shipping (`LOG_LEVEL=INFO`) and health polling against `/api/v1/health` (configured in `deploy/prometheus/prometheus.yml`).
- **Important:** Do not expose `uvicorn` directly on `0.0.0.0` in production; terminate TLS at Nginx.
