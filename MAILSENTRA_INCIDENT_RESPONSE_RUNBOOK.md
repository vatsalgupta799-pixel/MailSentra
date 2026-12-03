# MailSentra — Incident Response Runbook

## 1. Suspected JWT Secret Compromise
1. Generate a new `>= 32`-character CSPRNG `SECRET_KEY` and update your secrets manager.
2. Restart all MailSentra backend workers (immediately invalidates all previously issued JWTs).
3. Query `audit_records` for suspicious `actor_id` activity around the compromise window.

## 2. Ingestion API-Key Compromise
1. Generate a new `ms_live_...` API key via `generate_api_key()`.
2. Update `INGESTION_API_KEY` in the secrets manager and restart backend workers.
3. Reconfigure authorized receiving-MTA connectors (`TRUSTED_MTA_CONNECTORS`) with the rotated key.

## 3. Compromised Administrator Account
1. Disable the account immediately (`UPDATE users SET is_active = false WHERE email = ...`).
2. Rotate `SECRET_KEY` to revoke active sessions for that user.
3. Preserve `audit_records` and `scan_incidents` for forensic review; provision a fresh `SUPER_ADMIN` via `backend/scripts/create_admin.py`.

## 4. Database Corruption or Recovery
1. Stop ingestion workers (`POST /api/v1/scans/*`).
2. Preserve a read-only forensic snapshot of the current database.
3. Verify the latest encrypted backup (`sha256sum -c` + `gpg --decrypt` + `pg_restore --list`) and restore into PostgreSQL (`pg_restore --clean --if-exists`).
4. Run `alembic current` and verify `scan_incidents`, `alerts`, and `audit_records` counts before resuming traffic.

## 5. Threat-Intelligence Provider Outage
- `CircuitBreaker` automatically transitions failing providers to `CIRCUIT_OPEN` after 3 failures.
- Static URL, identity, attachment, and BEC analyzers remain active and fail-closed (`UNKNOWN` never implies `CLEAN`).

## 6. Suspicious Email Escalation & Audit Log Preservation
- Escalate `MALICIOUS` / high-score `SUSPICIOUS` incidents in **Alerts & Incidents**, inspect `ExplainableVerdictPanel` evidence, and export `audit_records` read-only (`append-only`, never mutate or truncate).
