# MailSentra — Final Security Audit

**Repository:** `C:\Users\vatsa\OneDrive\Desktop\MailSantra`  
**Audited Baseline Commit:** `2eab7d3`  
**Audit Date:** 2026-12-03  
**Audit Verdict:** **`READY FOR FINAL INDEPENDENT SECURITY AUDIT`**

## 1. Code-Level Security Controls Verified
- **Authentication & RBAC:** JWT `HS256` with `iss`, `aud`, `iat`, `exp`, `sub` validation; bcrypt password hashing; constant-time `secrets.compare_digest` API-key verification; login rate limiting (`429`); inactive user rejection; `require_roles` RBAC; tenant isolation (`tenant_id`).
- **`FORGED_AUTHRES` & Trust Boundaries:** `IngestionSource.DIRECT_UPLOAD` isolates uploaded `.eml` files (`trusted_smtp_metadata=None`). Raw `Authentication-Results`, `ARC-Authentication-Results`, `Received`, `List-Id`, and `DKIM-Signature` headers cannot manufacture trusted SPF/DKIM/DMARC results.
- **Receiving-MTA Contract (`/api/v1/scans/smtp-relay`):** Derives `is_trusted_mta` strictly from server-configured `TRUSTED_MTA_CONNECTORS` (rejects forged client flags/connectors with `403`), requires `LOCAL_AUTHSERV_ID` (`503` if unset), enforces 300s timestamp window (`401`), and consumes nonces atomically in persistent `relay_nonces` DB table (`409` on replay).
- **Threat-Intelligence SSRF & Circuit Breaker:** `validate_feed_url()` enforces `https://`, `APPROVED_FEED_HOSTS`, IPv4/IPv6 private/reserved IP blocking, and DNS-resolved IP checking (`resolve_dns=True`); `CircuitBreaker` is thread-safe (`threading.Lock`) and `UNKNOWN` never implies `CLEAN`.
- **CORS, Headers & Production Startup:** Explicit CORS method/header allowlists; wildcard `*` rejected in `production`; CSP, HSTS (conditional), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Cache-Control: no-store` on `/api/v1/*`; OpenAPI/Swagger disabled in `production`.
- **Deprecation Cleanup:** Replaced `tldextract.registered_domain` fallback in `domain_utils.py` with `top_domain_under_public_suffix` (`0` warnings in `test_display_name_brand_impersonation.py`).

## 2. Unverified External Infrastructure
Live PostgreSQL server, live receiving-MTA server, live external threat-intelligence feeds, provisioned TLS certificates, off-host backup storage, and centralized monitoring remain **`NOT VERIFIED`** locally.
