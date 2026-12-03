# MailSentra — Final Database Reconciliation, Dashboard Consistency & Security Retest Report

**Date:** 2026-12-03  
**Repository:** `C:\Users\vatsa\OneDrive\Desktop\MailSantra`  
**GitHub:** `https://github.com/vatsalgupta799-pixel/MailSentra`

---

## 1. Executive Summary

**Status:** **READY WITH OPERATIONAL PRECAUTIONS**

- All `942` backend tests pass (`942 passed, 18 warnings in 23.59s`), the frontend TypeScript check and Vite production build succeed (`0` errors, `6.09s`), and the live FastAPI + React/Three.js/Motion stack is operational.
- **Database Reconciliation:** The active FastAPI process (`cd backend; python main.py`) uses `backend/mailsentra.db` (`14` scans, `5` users, `12` audit records, `0` alerts), whereas root `mailsentra.db` (`0` scans, `3` users, `14` audit records, `0` alerts) is a separate cleaned database created when commands were previously run from the repository root.
- **Dashboard Counter Discrepancy:** Explained deterministically by `/api/v1/scans/stats` summing only `CLEAN + SUSPICIOUS + MALICIOUS` (`1 + 4 + 1 = 6`), while `8` older `COMPLETED` rows in `backend/mailsentra.db` carry `risk_tier = 'PENDING'`.
- **Security Retests:** Both **PROBE A** (dual forged unauthenticated mailing-list headers on non-brand domains) and **PROBE B** (malformed/truncated `.p7s` PKCS#7 attachments falling through to `SAFE`) **reproduced** in isolated in-memory testing and remain documented for a separate future remediation task.

---

## 2. Database Inventory

Inspected both SQLite databases strictly in read-only mode (`file:...?mode=ro`):

| Metric | `C:\Users\vatsa\OneDrive\Desktop\MailSantra\mailsentra.db` | `C:\Users\vatsa\OneDrive\Desktop\MailSantra\backend\mailsentra.db` |
| :--- | :--- | :--- |
| **File Size** | `458,752` bytes | `192,512` bytes |
| **SQLite `PRAGMA integrity_check`** | `ok` | `ok` |
| **SQLite `PRAGMA foreign_key_check`** | `[]` (0 violations) | `[]` (0 violations) |
| **Tables** | `users`, `scan_incidents`, `audit_records`, `alerts` | `users`, `scan_incidents`, `audit_records`, `alerts` |
| **`users`** | `3` (`SUPER_ADMIN`: `3`) | `5` (`SOC_ANALYST`: `1`, `SUPER_ADMIN`: `4`) |
| **`scan_incidents`** | `0` | `14` (`CLEAN`: `1`, `SUSPICIOUS`: `4`, `MALICIOUS`: `1`, `PENDING`: `8`) |
| **`scan_incidents.created_at` Range** | `(None, None)` | `2026-11-24 16:22:21.386413` to `2026-12-03 14:00:07.314345` |
| **`alerts`** | `0` | `0` |
| **`audit_records`** | `14` (`EMAIL_INGESTED_AND_PARSED`: `14`) | `12` (`EMAIL_INGESTED_AND_PARSED`: `12`) |
| **`audit_records.created_at` Range** | `2026-11-28 12:55:22.993469` to `2026-12-02 08:17:05.188554` | `2026-11-24 17:20:04.970991` to `2026-12-03 14:00:07.329866` |

---

## 3. Database Reconciliation

- **Why Two Databases Exist:** `backend/app/core/config.py` defines `DATABASE_URL = "sqlite+aiosqlite:///./mailsentra.db"` (a relative SQLite path). Running scripts or Uvicorn from the repository root (`MailSantra\`) opens `MailSantra\mailsentra.db` (which was previously cleaned of test scans to `0` `scan_incidents`), whereas running `cd backend; python main.py` per `README.md` opens `MailSantra\backend\mailsentra.db` (which retained `13` historical scans from `2026-11-24` onward, plus scan `#14` uploaded during live browser verification).
- **Currently Active Database:** The running FastAPI process (launched from `backend/`) and the live frontend (`http://localhost:5173/` via Vite proxy) both read from and write to **`backend/mailsentra.db`**.
- **Authoritative Future Strategy:** Standardize on one explicit database path configured via `DATABASE_URL` in `backend/.env` (or an absolute path resolved relative to `backend/app/core/config.py`) so working directory changes cannot silently target a different SQLite file.

---

## 4. Database Path Risk

- **Current Risk:** `DATABASE_URL: str = "sqlite+aiosqlite:///./mailsentra.db"` in `backend/app/core/config.py` (and no `.env` file present; only `backend/.env.example`) depends on `os.getcwd()`. Starting Uvicorn from `MailSantra\` vs `MailSantra\backend\` silently switches databases, leading to apparent "missing scans" or unexpected user/audit counts.
- **Recommended Stable Configuration (Future Implementation):** Resolve the SQLite path relative to `Path(__file__).resolve().parents[2]` (the `backend/` directory) or set an explicit `DATABASE_URL` in `backend/.env`.

---

## 5. Dashboard Counter Analysis

Inspected `backend/app/api/v1/endpoints/scans.py` (`get_dashboard_stats`, lines 192–239; `list_scans`, lines 242–255) and `backend/mailsentra.db`:

| Metric | DB Raw Count (`backend/mailsentra.db`) | `/api/v1/scans/stats` & Dashboard UI | Explanation |
| :--- | :---: | :---: | :--- |
| **Total Ingested** | `14` total rows (`13` before upload) | **`6`** (`5` before upload) | `get_dashboard_stats` computes `total = clean + suspicious + malicious` (`1 + 4 + 1 = 6`). It **excludes the `8` rows with `risk_tier = 'PENDING'`** (`status = 'COMPLETED'`), whereas `/api/v1/scans` returns all `14` rows (which `CyberSphere3D` and `Scan History` display). |
| **Clean Baseline** | `1` (`risk_tier = 'CLEAN'`) | **`1`** (`16.7%`) | Exact match (`1 / 6 = 16.7%`). |
| **Suspicious Tier** | `4` (`risk_tier = 'SUSPICIOUS'`) | **`4`** (`66.7%`) | Exact match (`4 / 6 = 66.7%`). |
| **Malicious Tier** | `1` (`risk_tier = 'MALICIOUS'`) | **`1`** (`16.7%`) | Exact match (`1 / 6 = 16.7%`). |
| **High Risk (>=70)** | `1` (`risk_score >= 70.0`) | **`1`** | Exact match (`SELECT COUNT(id) WHERE risk_score >= 70.0`). |
| **Detection Rate** | `(4 + 1) / 6 * 100` | **`83.3%`** | Exact match (`round(5 / 6 * 100, 1) = 83.3%`). |

**Conclusion:** Dashboard counters are internally consistent with `get_dashboard_stats`'s formula (`CLEAN + SUSPICIOUS + MALICIOUS`), representing **classified** scans rather than `PENDING`-tier legacy records.

---

## 6. PROBE A Results (Forged Mailing-List Headers)

Executed in isolated in-memory Python (`retest_probe_a.py`, no DB writes, no code edits):

| # | Test Case | Observed `IdentityAnalyzer` Indicators | `RiskEngine` Verdict (Score) | Reproduced? |
| :-: | :--- | :--- | :--- | :---: |
| 1 | Single forged `List-Id` | `['FROM_RETURN_PATH_MISMATCH']` | `SUSPICIOUS` (`57.0`) | Blocked |
| 2 | Dual forged headers (`List-Id` + `Precedence: list`) on non-brand `acme-corp.com` | `['MAILING_LIST_ENVELOPE_REWRITE']` | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 3 | Forged headers with high-risk TLD (`.xyz`) | `['FROM_RETURN_PATH_MISMATCH']` | `SUSPICIOUS` (`57.0`) | Blocked |
| 4 | Dual forged headers matching `Return-Path` (`evil-relay.org`) on non-brand | `['MAILING_LIST_ENVELOPE_REWRITE']` | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 5 | Legitimate mailing-list headers (`lists.python.org`) | `['MAILING_LIST_ENVELOPE_REWRITE']` | `CLEAN` (`0.0`) | Expected |
| 6 | Protected brand (`PayPal`) with dual list headers | `['FROM_RETURN_PATH_MISMATCH']` | `SUSPICIOUS` (`57.0`) | Blocked |

**Finding:** **PROBE A is REPRODUCED** for cases 2 and 4. Two unauthenticated list headers on a non-brand, non-high-risk-TLD domain suppress `FROM_RETURN_PATH_MISMATCH` without requiring DKIM/SPF/ARC authentication.

---

## 7. PROBE B Results (Truncated / Malformed PKCS#7 Attachment)

Executed in isolated in-memory Python (`retest_probe_b.py`, `filename="smime.p7s"`, `content_type="application/pkcs7-signature"`, no DB writes):

| # | Test Case | Observed `AttachmentAnalyzer` Severity & MIME | `RiskEngine` Verdict (Score) | Reproduced? |
| :-: | :--- | :--- | :--- | :---: |
| 1 | Valid minimal PKCS#7 `SignedData` DER | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | Expected |
| 2 | Truncated DER (`valid_der[:8]`) | `SAFE` (`application/octet-stream`, *"Clean attachment; no structural anomalies detected."*) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 3 | Invalid ASN.1 length (`\x30\x82\xff\xff...`) | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 4 | Incorrect `SignedData` OID (`...01.07.01`) | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 5 | Arbitrary bytes labelled `application/pkcs7-signature` | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 6 | Script-like content (`<script>alert(1)</script>`) | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 7 | Valid PEM-encoded `-----BEGIN PKCS7-----` | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | Expected |
| 8a | Empty `b""` | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |
| 8b | Oversized malformed `100 KB` (`b"X" * 102400`) | `SAFE` (`application/octet-stream`) | `CLEAN` (`0.0`) | **YES (Bypass)** |

**Finding:** **PROBE B is REPRODUCED.** When `_is_valid_pkcs7_signature` returns `False`, `AttachmentAnalyzer` falls through to standard MIME-mismatch checks where `detected_mime == "application/octet-stream"` skips mismatch reporting and `.p7s` is not in dangerous extensions, resulting in `SAFE` (`CLEAN 0.0`).

---

## 8. Regression Results

| Check | Exact Command | Exit Code | Counts & Warnings |
| :--- | :--- | :---: | :--- |
| Focused Mailing-List, Identity, Attachment & Phase 1/2 Tests | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/test_remediation_phase1.py backend/tests/test_phase2_security_hardening.py backend/tests/test_attachment_analyzer.py backend/tests/test_display_name_brand_impersonation.py -v` | `0` | **104 passed, 18 warnings in 0.93s** (`tldextract` `registered_domain` deprecation + `pytest_asyncio` loop scope warning) |
| Full Backend Test Suite | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/ -q` | `0` | **942 passed, 18 warnings in 23.59s** |
| Frontend TypeScript & Production Build | `cd frontend; npx tsc --noEmit; if ($LASTEXITCODE -eq 0) { npm run build }` | `0` | **0 TS errors; 2069 modules built in 6.09s** (`three-vendor` `535.49 kB` chunk notice) |

---

## 9. Critical Findings

| Severity | Finding | Module | Evidence & Impact | Recommended Correction (Future Task) |
| :-: | :--- | :--- | :--- | :--- |
| **MEDIUM** | **PROBE A:** Dual forged unauthenticated mailing-list headers suppress `FROM_RETURN_PATH_MISMATCH` | `backend/app/modules/identity/mailing_list_utils.py` | Cases 2 & 4 scored `CLEAN (0.0)` with `MAILING_LIST_ENVELOPE_REWRITE`. | Require `DKIM`/`SPF`/`ARC` alignment with the list domain before granting mailing-list envelope-rewrite exemption. |
| **MEDIUM** | **PROBE B:** Malformed/truncated/arbitrary `.p7s` attachments fall through to `SAFE` | `backend/app/modules/attachment_analysis/analyzer.py` | Cases 2, 3, 4, 5, 6, 8a, 8b all returned `SAFE` (`CLEAN 0.0`). | Flag attachments declared as `application/pkcs7-signature` (`.p7s`) that fail `_is_valid_pkcs7_signature` (and non-empty PEM/DER validation) as `SUSPICIOUS` (or `MALICIOUS` if script/executable bytes are present). |
| **LOW** | Relative `DATABASE_URL` creates working-directory dependency | `backend/app/core/config.py` | Two DBs exist (`mailsentra.db` vs `backend/mailsentra.db`) with different counts. | Anchor SQLite `DATABASE_URL` to `backend/` via `Path(__file__).resolve()` or explicit `backend/.env`. |
| **INFO** | `8` legacy `COMPLETED` rows have `risk_tier = 'PENDING'` | `backend/app/api/v1/endpoints/scans.py` | `Total Ingested` reports `6` classified scans while `Scan History` shows `14` rows. | Clarify label ("Classified Scans") or backfill/exclude `PENDING` rows consistently across views in a future cleanup. |

---

## 10. Academic Demonstration Preparation

1. **Authoritative Demonstration Database:** Use `backend/mailsentra.db` (or if a 0-scan clean slate is desired, back up both DBs and start only from the verified directory). Do **not** mix working directories.
2. **Pre-Demo Backup Procedure:**
   ```powershell
   Copy-Item backend\mailsentra.db backend\mailsentra.db.demo_backup
   ```
3. **Repeatable Startup Sequence:**
   - **Terminal 1 (Backend — must be started inside `backend/`):**
     ```powershell
     cd C:\Users\vatsa\OneDrive\Desktop\MailSantra\backend
     .\.venv\Scripts\python.exe main.py
     ```
   - **Terminal 2 (Frontend):**
     ```powershell
     cd C:\Users\vatsa\OneDrive\Desktop\MailSantra\frontend
     npm run dev
     ```
4. **Pre-Demo Verification:**
   - Check `http://127.0.0.1:8000/api/v1/health` returns `database_connected: true`.
   - Open `http://localhost:5173/` and confirm `Database: ONLINE` and `Scan History` matches `backend/mailsentra.db`.

---

## 11. Final Honest Assessment

1. **Is the active database identified?** **Yes** — `backend/mailsentra.db` is the active database used by FastAPI and the live frontend.
2. **Are the two databases understood?** **Yes** — `mailsentra.db` (root) has `0` scans / `3` users / `14` audit records; `backend/mailsentra.db` has `14` scans / `5` users / `12` audit records due to relative `./mailsentra.db` resolution.
3. **Are dashboard metrics consistent?** **Yes**, with respect to `get_dashboard_stats`'s formula (`CLEAN + SUSPICIOUS + MALICIOUS = 6`), which excludes the `8` legacy `PENDING` rows shown in `Scan History` (`14` total).
4. **Does PROBE A reproduce?** **Yes** (Cases 2 and 4: dual unauthenticated list headers on non-brand domains).
5. **Does PROBE B reproduce?** **Yes** (Cases 2–6, 8a, 8b: malformed/truncated/arbitrary `.p7s` files classify as `SAFE`).
6. **Are existing tests still passing?** **Yes** — `942 passed` in `backend/tests/`, `104 passed` in focused tests, and `tsc --noEmit` + `npm run build` passed (`0` errors).
7. **Is the application ready for academic demonstration?** **Yes (with operational precautions)** — start the backend strictly from `backend/` and disclose the `PENDING` row count nuance and PROBE A/B limitations honestly.
8. **Is it production-ready?** **No** — PROBE A, PROBE B, relative SQLite pathing, and production secret/auth configuration must be hardened first.
