# MailSentra — Final Independent Security, Performance & Academic Demonstration Certification Report

**Date:** 2026-12-03  
**Repository:** `C:\Users\vatsa\OneDrive\Desktop\MailSantra`  
**GitHub:** `https://github.com/vatsalgupta799-pixel/MailSentra`

---

## 1. Executive Verdict

**Verdict:** **READY FOR ACADEMIC DEMONSTRATION**

MailSentra's complete stack (FastAPI backend, SQLite persistence, deterministic detection pipeline, RiskEngine, ExplainableVerdictPanel, Motion animations, Three.js visualizations + 2D fallback, and all 7 SOC frontend sections) is operational, consistent, and verified end-to-end (`959/959` backend tests passing, `0` TypeScript errors, `0` browser console errors).

### Explicit Certification Answers
- **Are PROBE A and PROBE B genuinely fixed?** **PROBE B is genuinely fixed.** **PROBE A is fixed for unauthenticated/forged mailing-list headers**, with one **MEDIUM** residual edge case discovered during this audit: injecting a forged `Authentication-Results` header directly into a raw `.eml` upload (`FORGED_AUTHRES`) still satisfies `_extract_authenticated_list_domains` because `mailing_list_utils.py` reads `Authentication-Results` from untrusted `parsed_email.headers` rather than `LOCAL_AUTHSERV_ID`-scoped `TrustedSMTPMetadata` / verified DKIM output.
- **Is the database path deterministic?** **Yes** — `Settings().DATABASE_URL` resolves to `backend/mailsentra.db` regardless of working directory (`os.chdir(repo_root)` vs `os.chdir(backend/)`), while preserving explicit `DATABASE_URL` overrides (including PostgreSQL).
- **Are dashboard metrics consistent with persisted records?** **Yes** — `Total Ingested` (`14`) equals `classified_count` (`6`) + `pending_count` (`8`), matching `Scan History` (`14` rows) and `CyberSphere3D` (`14` nodes).
- **Is the detection pipeline fully connected?** **Yes** — all 7 backend modules (`Ingestion`, `Parser`, `Identity`, `AuthProtocols`, `UrlAnalyzer`, `AttachmentAnalyzer`, `ContentSocialEngineeringAnalyzer`) feed `RiskEngine.evaluate` and persist `ScanIncident`, `AuditRecord`, and qualifying `Alert` rows.
- **Does the frontend correctly consume backend data?** **Yes** — all 7 sections render real persisted API data and explainable telemetry without fabricated metrics.
- **Do authentication and RBAC work?** **Yes** — `/api/v1/audit` enforces `401 Unauthorized` when unauthenticated, `POST /api/v1/auth/login` issues a valid JWT, and authenticated `SUPER_ADMIN` sessions retrieve persisted `audit_records`.
- **Does the application work end to end?** **Yes** — verified via live HTTP/browser testing and automated tests.
- **Can it be demonstrated reliably to a teacher?** **Yes**, following the documented startup sequence (`backend/` + `frontend/`).
- **Is it production-ready?** **No** — requires fixing the `FORGED_AUTHRES` edge case, configuring production secrets (`SECRET_KEY`, `ENVIRONMENT=production`, `REQUIRE_INGESTION_AUTH=true`), migrating to PostgreSQL, and adding live threat-intelligence/DNS feeds.

---

## 2. Phase 3 Fix Verification

### PROBE A — Mailing-List Trust
- **Verified Fixed (`retest_probe_a.py` + `test_phase3_security_hardening.py`):**
  - Single forged `List-Id` → `SUSPICIOUS (57.0)` (`FROM_RETURN_PATH_MISMATCH`)
  - Dual forged `List-Id` + `Precedence: list` without auth → `SUSPICIOUS (57.0)`
  - Dual forged `List-Id` + `List-Unsubscribe` matching `Return-Path` without auth → `SUSPICIOUS (57.0)`
  - Forged high-risk TLD (`.xyz`) even with `Authentication-Results` → `SUSPICIOUS (57.0)`
  - Protected commercial brand (`PayPal`) with dual list headers + auth → `SUSPICIOUS (57.0)`
  - Legitimate mailing list with aligned `Authentication-Results` (`dkim=pass`/`spf=pass`) → `CLEAN (0.0)` (`MAILING_LIST_ENVELOPE_REWRITE`)
- **Independent Audit Edge Case (`FORGED_AUTHRES`):**
  - Raw `.eml` containing `List-Id` + `Precedence: list` + attacker-injected `Authentication-Results: mx.attacker-relay.com; dkim=pass header.d=attacker-relay.com` returned `CLEAN (0.0)` (`MAILING_LIST_ENVELOPE_REWRITE`).

### PROBE B — PKCS#7 Attachment Validation
- **Verified Fixed (`retest_probe_b.py` + `test_phase3_security_hardening.py` + `test_remediation_phase1.py`):**
  - Valid minimal PKCS#7 DER → `SAFE` (`CLEAN 0.0`)
  - Valid PEM `-----BEGIN PKCS7-----` → `SAFE` (`CLEAN 0.0`)
  - Valid PGP signature (`test_4_legitimate_pgp_signature_with_fallback_bin_is_safe`) → `SAFE`
  - Truncated DER → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Invalid ASN.1 length (`\x30\x82\xff\xff...`) → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Incorrect `SignedData` OID → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Arbitrary bytes labelled `application/pkcs7-signature` → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Empty `b""` → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Oversized malformed `100 KB` → `SUSPICIOUS` (`SUSPICIOUS 52.0`)
  - Script-like `<script>alert(1)</script>` → `MALICIOUS` (`MALICIOUS 87.0`)

---

## 3. Database and Persistence Certification

- **Deterministic Path:** Verified in `test_database_url_is_independent_of_working_directory` and `test_database_url_explicit_override_preserved`.
- **Authoritative Database (`backend/mailsentra.db`):**
  - `PRAGMA integrity_check`: `[('ok',)]` | `PRAGMA foreign_key_check`: `[]`
  - `users`: `5` | `scan_incidents`: `14` | `alerts`: `0` | `audit_records`: `12`
- **Legacy Cleaned Root Database (`mailsentra.db`, preserved untouched):**
  - `PRAGMA integrity_check`: `[('ok',)]` | `PRAGMA foreign_key_check`: `[]`
  - `users`: `3` | `scan_incidents`: `0` | `alerts`: `0` | `audit_records`: `14`
- **Backups:** Created in `scratch/db_backup_cert/` before certification checks.

---

## 4. Dashboard Consistency

Verified against live `/api/v1/scans/stats` (`54.8 ms`) and live `Overview` UI:
- `Total Ingested`: **`14`** (`6 classified • 8 pending`) — matches `Scan History` (`14` rows) and `CyberSphere3D` (`14 ACTIVE NODES`).
- `Clean Baseline`: **`1`** (`16.7%`) | `Suspicious Tier`: **`4`** (`66.7%`) | `Malicious Tier`: **`1`** (`16.7%`).
- `High Risk (>=70)`: **`1`** | `Detection Rate`: **`83.3%`** (`(4 + 1) / 6 * 100`).
- **Minor UI Label Note:** The `Detection Rate` card subtext still reads `(Suspicious + Malicious) / Total`, whereas the denominator when `pending_count > 0` is `classified_count` (`6`).

---

## 5. Security Architecture Findings

- **JWT & RBAC:** HS256 JWT with issuer/audience checks, login rate-limiting (`429`), production secret/default-password guards, and tenant isolation (`test_audit_and_hardening_remediation.py`, `test_jwt_and_session_security.py` all pass).
- **Ingestion & DoS Bounds:** `15 MB` max email size, `250` MIME parts, `500` URLs, `50` attachments, `10 MB` per attachment, `10 MB` PKCS#7 validation cap.
- **SSRF Protection:** `UrlAnalyzer` uses `OfflineReputationProvider` with zero outbound HTTP requests.
- **Fail-Closed Pipeline:** `RiskEngine` tracks `failed_modules` across analyzers so module exceptions cannot silently yield `CLEAN`.
- **Residual Security Finding:** `FORGED_AUTHRES` in `mailing_list_utils.py` (see Section 2 & 12).

---

## 6. Detection Pipeline Integration

Inspected `backend/app/services/scan_service.py`:
- Connected end-to-end: `EmailIngestionService.ingest` → `EmailParser.parse` → Duplicate `Message-ID` check → `SenderIdentityAnalyzer` → `AuthProtocolsAnalyzer` → `UrlAnalyzer` → `AttachmentAnalyzer` → `ContentSocialEngineeringAnalyzer` → `RiskEngine.evaluate` → `ScanIncident` + `AuditRecord` + `Alert` (when `MALICIOUS` or `risk_score >= 70.0`).
- No disconnected detection modules found.

---

## 7. Frontend Verification

Verified all 7 sections in live browser (`http://localhost:5173/`, `1280x800` & `375x812`) with **0 console errors or runtime warnings**:
1. **Overview:** `Database: ONLINE`, `Total Ingested: 14` (`6 classified • 8 pending`), `CyberSphere3D` WebGL `<canvas>`, tier pills, queues.
2. **Email Scanner:** Accessible upload dropzone (`role="button"`, `tabIndex="0"`), `Parse & Normalize` button.
3. **Scan History:** `14` rows, `Load Details` on `#14`, `ExplainableVerdictPanel` ("Why This Verdict?" + "What Should You Do?"), `LinkGuidanceCard`, 4 detail tabs.
4. **Threat Intel:** 3D relationship graph `<canvas>` (`515x358`) + `Entity & Signal Breakdown` (`observed` vs `inferred`).
5. **Alerts & Incidents:** `200 OK`, clean empty state, working search/status filter controls.
6. **Audit Trail:** `401` RBAC gate when unauthenticated → `Authenticate as Dev Admin` (`200 OK`) → `12` persisted `audit_records`.
7. **Settings & Mobile Drawer:** `ONLINE`, `1.0.0-phase2`, `SUPER_ADMIN` JWT session, `WEBGL 3D ENABLED` ↔ `2D FALLBACK ACTIVE` toggle, mobile drawer (`375x812`) open/navigate/auto-close.

---

## 8. Performance and Reliability

- **Live Backend Latencies:** `/api/v1/health` (`190.1 ms`), `/api/v1/scans/stats` (`54.8 ms`), `/api/v1/scans?limit=50` (`37.1 ms`), `/api/v1/alerts?limit=50` (`34.6 ms`).
- **Frontend Production Bundle:** `index-CJUSTrst.css` (`36.43 kB`), `motion-vendor` (`132.62 kB`), `react-vendor` (`140.87 kB`), `index` (`215.57 kB` / `63.29 kB` gzip), `three-vendor` (`535.49 kB` / `133.02 kB` gzip). `three-vendor` is the sole chunk > `500 kB`.

---

## 9. Academic Demonstration Results

| # | Workflow | Verification Method & Result |
| :-: | :--- | :--- |
| 1 | Legitimate email → `CLEAN` | Verified via `test_probe_a_5` (`CLEAN 0.0`) & `CyberSphere3D` `Clean` (`#10`, `0.0`) |
| 2 | Suspicious email → `SUSPICIOUS` | Verified via live upload/detail of `#14` (`05_mismatched_from_replyto.eml`, `SUSPICIOUS 59.0`) |
| 3 | Brand impersonation | Verified via `test_display_name_brand_impersonation.py` & `test_remediation_phase1.py::test_2` (`MALICIOUS >= 75.0`) |
| 4 | Organizational identity mismatch | Verified via `test_remediation_phase1.py::test_10` |
| 5 | Forged mailing-list headers | Verified via `retest_probe_a.py` (`SUSPICIOUS 57.0` for unauthenticated dual headers) |
| 6 | Invalid PKCS#7 attachment | Verified via `retest_probe_b.py` (`SUSPICIOUS 52.0` / `MALICIOUS 87.0`, never `SAFE`) |
| 7 | Malformed email handling | Verified via `test_attachment_analyzer.py` & `#9` (`Malformed Sender Address Header Test`, `SUSPICIOUS 57.0`) |
| 8 | Scan history & scan-detail | Verified in live browser (`14` rows, `#14` `ExplainableVerdictPanel` & 4 tabs) |
| 9 | Threat Intelligence graph | Verified in live browser (`#14`, 3D `<canvas>` + observed/inferred breakdown) |
| 10 | Alerts & incident management | Verified in live browser (`200 OK` empty state) & `test_alert_triage_status_patch` |
| 11 | Authenticated Audit Trail | Verified in live browser (`401` gate → JWT login → `12` records) |

---

## 10. Automated Test Results

| Suite | Exact Command | Exit Code | Passed / Failed / Skipped | Warnings |
| :--- | :--- | :---: | :---: | :--- |
| Focused PROBE A/B, DB, Dashboard, Auth/RBAC, Identity & Attachment Suites | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/test_phase3_security_hardening.py backend/tests/test_remediation_phase1.py backend/tests/test_phase2_security_hardening.py backend/tests/test_dashboard_and_alerts.py backend/tests/test_audit_and_hardening_remediation.py backend/tests/test_jwt_and_session_security.py backend/tests/test_attachment_analyzer.py backend/tests/test_display_name_brand_impersonation.py -q` | `0` | **147 passed, 0 failed, 0 skipped** | `18` (`tldextract` `registered_domain` deprecation + `pytest_asyncio` loop scope) |
| Full Backend Test Suite | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/ -q` | `0` | **959 passed, 0 failed, 0 skipped** | `18` (`tldextract` + `pytest_asyncio`) |
| Frontend TypeScript & Vite Build | `cd frontend; npx tsc --noEmit; if ($LASTEXITCODE -eq 0) { npm run build }` | `0` | **0 TS errors; 2069 modules built in 6.54s** | `three-vendor` (`535.49 kB`) chunk-size notice |

Matches the Phase 3 baseline (`959` passing backend tests).

---

## 11. GitHub and Documentation Readiness

- **`.gitignore`:** Properly excludes `*.db`, `mailsentra.db`, `backend/mailsentra.db`, `.env`, `node_modules/`, `frontend/dist/`, `.venv/`, and `*.log`.
- **Git Status:** Clean of accidental secrets; contains uncommitted Phase 1–3 code/test/frontend changes and audit/remediation reports (not staged/committed per rules).
- **`README.md`:** Badge at line 8 still states `Tests-904 Passing` (now `959` passing); startup instructions (`cd backend; python main.py` + `cd frontend; npm run dev`) are accurate.

---

## 12. Critical Findings and Severity

| Severity | Finding | Location | Recommendation |
| :-: | :--- | :--- | :--- |
| **MEDIUM** | `FORGED_AUTHRES`: Raw `.eml` ingress `Authentication-Results` header is trusted by `_extract_authenticated_list_domains` without `LOCAL_AUTHSERV_ID` / `TrustedSMTPMetadata` verification | `backend/app/modules/identity/mailing_list_utils.py` | Only trust `Authentication-Results` when `TrustedSMTPMetadata` / `LOCAL_AUTHSERV_ID` validates the receiving MTA, or require `AuthProtocolsAnalyzer` verified `DKIM` pass. |
| **INFO** | `Detection Rate` card subtext reads `(Suspicious + Malicious) / Total` while denominator is `classified_count` (`6`) when `pending_count > 0` (`8`) | `frontend/src/pages/Dashboard.tsx` | Update subtext to `(Suspicious + Malicious) / Classified` when `pendingCount > 0`. |
| **INFO** | `README.md` test badge (`904 Passing`) is behind current `959` count | `README.md` | Update badge before final GitHub release. |

---

## 13. Remaining Limitations

- `OfflineReputationProvider` is offline-only (no live external URL/DNS threat feeds).
- `8` legacy `PENDING` rows remain in `backend/mailsentra.db` (preserved intentionally).
- Dynamic `prefers-reduced-motion` emulation (`page.emulateMedia()`) is unsupported in the browser subagent sandbox (verified statically via `<MotionConfig reducedMotion="user">` and `useReducedMotion()`).

---

## 14. Prioritized Recommendations

1. **Before Academic Demo:** No blocking code changes required; start backend from `backend/` (`.\.venv\Scripts\python.exe main.py`) and frontend from `frontend/` (`npm run dev`).
2. **Post-Demo / Pre-Production:**
   - Restrict `_extract_authenticated_list_domains` in `mailing_list_utils.py` to trusted/verified MTA `Authentication-Results` (`LOCAL_AUTHSERV_ID` / `TrustedSMTPMetadata`) or verified DKIM cryptographic output.
   - Update `README.md` badge (`959 Passing`) and `Dashboard.tsx` `Detection Rate` subtext.
   - Configure production `.env` (`SECRET_KEY`, `ENVIRONMENT=production`, PostgreSQL `DATABASE_URL`).

---

## 15. Final Honest Assessment

MailSentra has been independently verified end-to-end and is **READY FOR ACADEMIC DEMONSTRATION**. All `959` backend tests pass, the frontend builds cleanly with `0` TypeScript errors, all 7 SOC sections operate against real persisted data in `backend/mailsentra.db` with `0` browser console errors, PROBE B is completely closed, and PROBE A is closed for unauthenticated/forged mailing-list headers (with the `FORGED_AUTHRES` ingress-header trust boundary and production hardening items transparently documented for future work).
