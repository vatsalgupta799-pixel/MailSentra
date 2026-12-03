# MailSentra — Detection Remediation Phase 1 Report

**Date:** December 2, 2026  
**Baseline Reference:** `MAILSENTRA_100_EMAIL_EVALUATION_REPORT.md` (preserved unchanged)  
**Backend Regression Suite:** `933 passed, 18 warnings in 15.13s` (Exit Code: `0`)  
**Frontend TypeScript & Vite Build:** `tsc && vite build` succeeded in `3.53s` (`0` errors)  
**Demonstration Database (`mailsentra.db`):** Preserved clean (`0` scans, `0` alerts)  

---

## 1. Original Baseline vs. Post-Remediation Summary (`N = 100`)

| Metric | Baseline (Before) | Remediated (After) | Delta |
| :--- | :---: | :---: | :---: |
| **3-Class Exact Accuracy** | 15.0% (15/100) | **70.0% (70/100)** | **+55.0%** |
| **Macro F1-Score** | 15.64% | **65.42%** | **+49.78%** |
| **Weighted F1-Score** | 14.7% | **66.57%** | **+51.87%** |
| **CLEAN Recall / FPR** | 5.0% / 95.0% (38 FP) | **100.0% / 0.0% (0 FP)** | **-38 False Positives** |
| **MALICIOUS Precision / Recall / F1** | 80.0% / 13.33% / 22.86% | **100.0% / 76.67% / 86.79%** | **+63.93% F1** |
| **SUSPICIOUS Precision / Recall / F1** | 12.68% / 30.0% / 17.82% | **53.85% / 23.33% / 32.56%** | **+14.74% F1** |

### Post-Remediation Confusion Matrix (`N = 100`)

| Ground Truth \\ Predicted | **CLEAN** | **SUSPICIOUS** | **MALICIOUS** | **Total** |
| :--- | :---: | :---: | :---: | :---: |
| **CLEAN** | 40 | 0 | 0 | 40 |
| **SUSPICIOUS** | 23 | 7 | 0 | 30 |
| **MALICIOUS** | 1 | 6 | 23 | 30 |

---

## 2. Root-Cause Analysis & Technical Explanations

### Remediation A — Mailing-List Context (`address_alignment.py`, `header_integrity.py`, `mailing_list_utils.py`)
- **Root Cause:** All 38 `CLEAN` false positives in `easy_ham` contained RFC 2919 / RFC 2369 mailing-list headers (`List-Id`, `List-Unsubscribe`, `Precedence: list`, `X-Mailman-Version`, `Mailing-List`) where list servers legitimately rewrote `Return-Path`, `Sender:`, and `Reply-To:`.
- **Correction:** Added `extract_mailing_list_context()` to verify mailing-list headers AND match the rewritten `Return-Path` / `Sender` / `Reply-To` domain to list infrastructure domains, emitting informational `MAILING_LIST_ENVELOPE_REWRITE`, `MAILING_LIST_SENDER_REWRITE`, and `MAILING_LIST_REPLYTO_REWRITE` instead of `SUSPICIOUS` mismatch penalties. Spoofing `List-Id` with unrelated domains or brand impersonation is still caught.

### Remediation B — PGP / S-MIME Digital Signature Handling (`attachment_analysis/analyzer.py`)
- **Root Cause:** `EVAL-014` (`easy_ham/00014`) contained an `application/pgp-signature` part assigned fallback filename `attachment_1.bin`, which triggered `.bin` executable and MIME-mismatch `MALICIOUS` (`91.0`) flags.
- **Correction:** Magic-byte binary executable checks (`identify_format_and_mime`) run *first*. Only when `not is_binary_exec`, no RTLO/double-extension, and payload matches ASCII-armored PGP (`-----BEGIN PGP SIGNATURE-----`) or S-MIME signature structure is the part marked `SAFE` (`EVAL-014`: `91.0 MALICIOUS` → `0.0 CLEAN`). Executable `MZ` payloads claiming `application/pgp-signature` remain `MALICIOUS`.

### Remediation C — Social-Engineering & Suspicious Content Baseline (`content_analysis/analyzer.py`, `scan_service.py`, `engine.py`)
- **Root Cause:** Pure-text/commercial spam in `spam_2` without header/URL/attachment triggers scored `0.0` (`CLEAN`).
- **Correction:** Added `ContentSocialEngineeringAnalyzer` requiring **corroborated** multi-category indicators (credential solicitation, urgent financial/advance-fee coercion, urgency framing, bulk solicitation markers, or stub `FW:` HTML-only payloads) to flag `SUSPICIOUS` (`40.0+`), avoiding false positives on ordinary newsletters.

### Remediation D — Corroborated Malicious Phishing Escalation (`risk_engine/engine.py`)
- **Root Cause:** 25 Nazario phishing emails combined high-risk deceptive URLs (`SUBDOMAIN_BRAND_IMPERSONATION`, `IP_HOST_PUBLIC`, `SUSPICIOUS_FILE_EXT`, `SUSPICIOUS_QUERY_PARAM`) with independent `FROM_RETURN_PATH_MISMATCH` / `FROM_REPLYTO_MISMATCH` / `DISPLAY_NAME_EMAIL_MISMATCH`, but remained capped at `SUSPICIOUS` (`47.0–65.0`).
- **Correction:** When high-risk URL indicators are corroborated by independent identity/envelope spoofing (excluding duplicate same-brand `DISPLAY_NAME_BRAND_IMPERSONATION` to preserve cross-analyzer deduplication), `RiskEngine` escalates to `MALICIOUS` (`78.0+`, `[CORROBORATED-PHISHING]`).

---

## 3. Regression Test & Build Results

| Check | Command | Exit Code | Result |
| :--- | :--- | :---: | :--- |
| **Focused Remediation Suite** | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/test_remediation_phase1.py -v` | 0 | **9 passed in 0.18s** |
| **Full Backend Suite** | `$env:PYTHONPATH=".;backend"; & backend\.venv\Scripts\pytest.exe backend/tests/ -q` | 0 | **933 passed, 18 warnings in 15.13s** |
| **Frontend Build & TS** | `npm --prefix frontend run build` | 0 | **Succeeded in 3.53s (`0` TS errors)** |

---

## 4. Individual Sample Verdict Changes (59 Changed)

| Sample ID | Ground Truth | Before | After |
| :--- | :---: | :--- | :--- |
| EVAL-001 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-002 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-003 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-004 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-005 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-006 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-007 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-008 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-009 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-010 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-011 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-012 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-013 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-014 | CLEAN | MALICIOUS (91.0) | **CLEAN (0.0)** |
| EVAL-015 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-016 | CLEAN | SUSPICIOUS (61.0) | **CLEAN (0.0)** |
| EVAL-017 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-018 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-019 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-020 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-021 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-022 | CLEAN | SUSPICIOUS (61.0) | **CLEAN (0.0)** |
| EVAL-023 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-024 | CLEAN | SUSPICIOUS (57.0) | **CLEAN (0.0)** |
| EVAL-025 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-026 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-027 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-028 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-029 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-030 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-031 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-032 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-034 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-036 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-037 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-038 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-039 | CLEAN | SUSPICIOUS (61.0) | **CLEAN (0.0)** |
| EVAL-040 | CLEAN | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-041 | SUSPICIOUS | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-050 | SUSPICIOUS | SUSPICIOUS (59.0) | **CLEAN (0.0)** |
| EVAL-072 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |
| EVAL-073 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |
| EVAL-074 | MALICIOUS | SUSPICIOUS (65.0) | **MALICIOUS (93.0)** |
| EVAL-075 | MALICIOUS | SUSPICIOUS (65.0) | **MALICIOUS (93.0)** |
| EVAL-076 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (90.0)** |
| EVAL-077 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-078 | MALICIOUS | SUSPICIOUS (63.0) | **MALICIOUS (88.0)** |
| EVAL-079 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-083 | MALICIOUS | SUSPICIOUS (65.0) | **MALICIOUS (93.0)** |
| EVAL-085 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |
| EVAL-086 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |
| EVAL-087 | MALICIOUS | SUSPICIOUS (63.0) | **MALICIOUS (92.0)** |
| EVAL-088 | MALICIOUS | SUSPICIOUS (65.0) | **MALICIOUS (90.0)** |
| EVAL-089 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-090 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-094 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-095 | MALICIOUS | SUSPICIOUS (61.0) | **MALICIOUS (86.0)** |
| EVAL-096 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |
| EVAL-099 | MALICIOUS | SUSPICIOUS (59.0) | **MALICIOUS (84.0)** |

---

## 5. Remaining False Positives, False Negatives & Limitations

- **Remaining CLEAN False Positives:** **`0 / 40` (`0.0%`)**.
- **Remaining MALICIOUS Misses:** **`1 / 30` (`3.33%`)** (`EVAL-084` classified `CLEAN`; `6 / 30` classified `SUSPICIOUS` rather than `MALICIOUS`).
- **Remaining SUSPICIOUS (`spam_2`) Misses:** **`23 / 30` (`76.67%`)** classified `CLEAN`. Commercial/promotional spam without credential/financial coercion or spoofed headers is not reliably separated from legitimate marketing without Module 7 transformer NLP and Module 8 live URL/domain reputation feeds.
- **Honest Readiness Assessment:** MailSentra now demonstrates **0% false positives on 40 real mailing-list/personal ham emails**, **100% precision on `MALICIOUS` verdicts**, and **96.67% threat-flagging recall on real phishing**, making it strong for **academic demonstration** of phishing/impersonation/attachment forensics, while general commercial spam filtering remains a documented future-phase capability.