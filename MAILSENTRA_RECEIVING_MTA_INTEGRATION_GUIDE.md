# MailSentra — Receiving-MTA Integration Guide

## 1. Trust-Boundary Architecture
- Uploaded `.eml` files (`POST /api/v1/scans/upload`, `/parse-raw`) use `IngestionSource.DIRECT_UPLOAD` with `trusted_smtp_metadata=None`. Raw `Authentication-Results`, `ARC-Authentication-Results`, `List-Id`, `Received`, and `DKIM-Signature` headers in uploaded files **never** manufacture trusted SPF/DKIM/DMARC results.
- Only `POST /api/v1/scans/smtp-relay` accepts `TrustedSMTPMetadata` under `IngestionSource.SMTP_RELAY`.

## 2. Requirements for Enabling `/api/v1/scans/smtp-relay`
1. Configure `LOCAL_AUTHSERV_ID` (RFC 8601 FQDN, e.g., `mx.example.com`). If unset, `/smtp-relay` returns `503 Service Unavailable`.
2. Authenticate the MTA connector with `X-API-Key: <INGESTION_API_KEY>` over HTTPS/mTLS.
3. Supply `is_trusted_mta=true`, `authenticated_connector_id`, `connecting_ip`, `relay_nonce` (unique per request), and `relay_timestamp` (within 300s window; stale timestamps return `401`, replayed nonces return `409`).

## 3. Verification Status
- Contract validation, `LOCAL_AUTHSERV_ID` gating, and nonce replay protection are verified via mocked API tests (`test_mta_and_threat_intel.py`).
- Live external SMTP server integration is **NOT VERIFIED** (no external MTA provisioned in this environment).
