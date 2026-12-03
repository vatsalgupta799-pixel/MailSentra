# MailSentra — Security Configuration & Incident Operations Guide

## 1. Mandatory Production Controls
- `ENVIRONMENT=production` (disables `/docs`, `/redoc`, `/openapi.json`, deactivates `admin@mailsentra.local`, enforces ingestion auth).
- `SECRET_KEY`: CSPRNG string `>= 32` characters (never reuse dev keys).
- `INGESTION_API_KEY`: High-entropy key (`ms_live_...`) verified via `secrets.compare_digest`.
- `ALLOWED_ORIGINS`: Explicit `https://...` origins only (wildcards `*` are rejected at startup).
- CORS allowlists in `backend/main.py`: `GET, POST, PUT, PATCH, DELETE, OPTIONS` and `Authorization, Content-Type, X-API-Key, X-Request-ID, Accept`.

## 2. Audit Logging & Sensitive Data Hygiene
- Append-only `audit_records` capture `actor_id`, `action`, `resource_type`, `resource_id`, `status`, and timestamps.
- Never log plaintext passwords, API keys, JWTs, database passwords, or full email bodies/attachments.

## 3. Incident Response Runbook
- **Suspected Credential / JWT Secret Compromise:** Rotate `SECRET_KEY` in secrets manager and restart workers (invalidates all active JWTs immediately); disable affected user accounts (`is_active=false`) and review `audit_records`.
- **API Key Compromise:** Generate a new `INGESTION_API_KEY`, update `REQUIRE_INGESTION_AUTH=true` / `INGESTION_API_KEY`, restart backend, and update trusted MTA connectors.
- **Database Recovery:** Stop ingestion, preserve current `audit_records` snapshot, restore verified encrypted `pg_dump` backup, run `alembic current`, and resume.
- **Threat-Intel Provider Outage:** Circuit breaker opens automatically after 3 consecutive failures; static heuristics and `RiskEngine` fail-closed behavior remain active.
