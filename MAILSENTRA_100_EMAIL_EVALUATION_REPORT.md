# MailSentra — Strict Real-World 100-Email Security Evaluation Report

**Evaluation Date:** December 2, 2026  
**Evaluation Mode:** Deterministic Offline Pipeline (`ScanService.ingest_and_parse` + `RiskEngine`, isolated SQLite DB `eval_isolated.db`)  
**Total Samples Acquired / Verified / Scanned:** **100 / 100 / 100** (`0` excluded, `0` errors)  
**Demonstration Database Impact:** **Zero** (`mailsentra.db` untouched)  

---

## 1. Executive Verdict

MailSentra is **suitable for controlled academic demonstration** of explainable, modular email threat analysis and targeted phishing/impersonation detection, **but is NOT production-ready as a standalone enterprise gateway** in its current configuration.

- **Strengths Observed:**
  - **96.67% Threat-Flagging Recall on Real Phishing (`29 / 30` Nazario samples):** 29 of 30 real-world phishing emails were flagged as `SUSPICIOUS` (`25`) or `MALICIOUS` (`4`), with only `1` (`3.33%`) missed as `CLEAN`.
  - **100% Pipeline Stability & Persistence Agreement (`100 / 100`):** Every sample parsed without crashing, persisted identically to the isolated database, and produced traceable module-level explanations.
- **Critical Weaknesses Discovered:**
  - **95.0% False-Positive Rate on Mailing-List Legitimate Mail (`38 / 40` `CLEAN` samples):** Mailing-list `Return-Path` (VERP), `Sender:`, and `Reply-To:` rewriting triggered `FROM_RETURN_PATH_MISMATCH` (`27`), `SENDER_FROM_MISMATCH` (`27`), and `FROM_REPLYTO_MISMATCH` (`14`), elevating 37 benign emails to `SUSPICIOUS`. Additionally, `EVAL-014` (`application/pgp-signature`) was misclassified as `MALICIOUS` due to a fallback `.bin` extension.
  - **70.0% False-Negative Rate on Pure-Text/Marketing Spam (`21 / 30` `SUSPICIOUS` samples):** Without Module 7 (NLP Semantic Intent) or Module 8 (Live Threat Intel), unsolicited commercial spam without spoofed headers or malicious URLs scored `0.0` (`CLEAN`).
  - **Strict 3-Class Exact-Match Accuracy:** **15.0% (`15 / 100`)**, Macro F1: **15.64%**, Weighted F1: **14.70%**.

---

## 2. Dataset Sources and Licensing

| Class | Count | Dataset Source | Identifier / Archive | Publication Date | License / Terms |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **CLEAN** | 40 | Apache SpamAssassin Public Corpus | `20030228_easy_ham.tar.bz2` | February 2003 | Original Sender Copyright / Research & Testing |
| **SUSPICIOUS** | 30 | Apache SpamAssassin Public Corpus | `20050311_spam_2.tar.bz2` | March 2005 | Original Sender Copyright / Restricted Research & Testing |
| **MALICIOUS** | 30 | Jose Nazario Phishing Corpus | `phishing3.mbox` | August 2007 | CC BY 4.0 |

---

## 3. Dataset Composition and Ground-Truth Methodology

- **Selection Method:** Deterministic sorted extraction with SHA-256 deduplication and minimum byte-length filtering (`>= 80` bytes for tar.bz2 members, `>= 120` bytes for mbox messages). Zero synthetic emails were included.
- **Labeling Rationale:**
  - `CLEAN` (`easy_ham`): Verified non-spam mailing-list and personal correspondence from SpamAssassin's curated ham corpus.
  - `SUSPICIOUS` (`spam_2`): Verified unsolicited bulk/deceptive spam (warning indicators present, though not necessarily credential-stealing malware/phishing).
  - `MALICIOUS` (`phishing3.mbox`): Documented real-world credential-harvesting phishing emails.
- **Verification Counts:** Acquired = `100`, Verified Labels = `100`, Scanned = `100`, Excluded / Unverified = `0`.

---

## 4. Three-Class Confusion Matrix (`N = 100`)

| Ground Truth \\ Predicted | **CLEAN** | **SUSPICIOUS** | **MALICIOUS** | **Total (Support)** |
| :--- | :---: | :---: | :---: | :---: |
| **CLEAN** | 2 | 37 | 1 | 40 |
| **SUSPICIOUS** | 21 | 9 | 0 | 30 |
| **MALICIOUS** | 1 | 25 | 4 | 30 |
| **Total Predicted** | 24 | 71 | 5 | **100** |

---

## 5. Precision, Recall, F1-Score, and Error Rates

| Class | Support | TP | FP | FN | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **CLEAN** | 40 | 2 | 22 | 38 | 8.33% | 5.0% | 6.25% |
| **SUSPICIOUS** | 30 | 9 | 62 | 21 | 12.68% | 30.0% | 17.82% |
| **MALICIOUS** | 30 | 4 | 1 | 26 | 80.0% | 13.33% | 22.86% |

- **Overall 3-Class Exact Accuracy:** **15.0%** (`15 / 100`)
- **Macro F1-Score:** **15.64%**
- **Weighted F1-Score:** **14.7%**
- **CLEAN False-Positive Rate (CLEAN classified SUSPICIOUS or MALICIOUS):** **95.0%** (`38 / 40`: `37` SUSPICIOUS, `1` MALICIOUS)
- **MALICIOUS False-Negative Rate (MALICIOUS classified CLEAN):** **3.33%** (`1 / 30`)
- **SUSPICIOUS Misclassified as CLEAN:** **70.0%** (`21 / 30`)
- **SUSPICIOUS Misclassified as MALICIOUS:** **0.0%** (`0 / 30`)

---

## 6. False-Positive and False-Negative Analysis

1. **Mailing-List False Positives (`37 / 40` `CLEAN` → `SUSPICIOUS`):**
   - `easy_ham` mailing-list traffic uses list-server `Return-Path` and `Sender:`/`Reply-To:` headers (`spamassassin.taint.org`, `yahoogroups.com`) that legitimately differ from the author's `From:` domain. `SenderIdentityAnalyzer` + `RiskEngine` scored these mismatches at `57.0–59.0` (`SUSPICIOUS`) without checking mailing-list headers (`List-Id`, `List-Unsubscribe`, `Precedence: list`).
2. **PGP Signature Attachment False Positive (`EVAL-014`, `CLEAN` → `MALICIOUS`, `91.0`):**
   - `easy_ham/00014` contained a MIME part `application/pgp-signature` assigned fallback name `attachment_1.bin`. `AttachmentAnalyzer` flagged `.bin` + MIME mismatch (`application/pgp-signature` vs `text/plain`) as `MALICIOUS`.
3. **Text-Only Spam False Negatives (`21 / 30` `SUSPICIOUS` → `CLEAN`, `0.0`):**
   - Marketing/bulk spam without header tampering, known brand spoofing, or suspicious URLs received `0.0` because NLP/content spam scoring (Module 7) and live blocklist lookups (Module 8) are deferred.
4. **Phishing Severity Under-Scoring (`25 / 30` `MALICIOUS` → `SUSPICIOUS`, `47.0–65.0`):**
   - 25 Nazario phishing emails were flagged (`SUSPICIOUS`) via `IP_HOST_PUBLIC`, `SUSPICIOUS_FILE_EXT`, and `FROM_RETURN_PATH_MISMATCH`, but did not cross the `75.0` `MALICIOUS` threshold without corroborating live threat-intel or PE malware attachments. Only `1` sample (`EVAL-084`, `phishing3.mbox#msg_13`) received `CLEAN` (`0.0`).

---

## 7. Detection Module Performance Summary

- **SenderIdentityAnalyzer:** Highly sensitive (`68` signals on `CLEAN`, `12` on `SUSPICIOUS`, `30` on `MALICIOUS`). Primary driver of mailing-list false positives due to strict `From`/`Return-Path`/`Sender`/`Reply-To` mismatch scoring.
- **UrlAnalyzer:** Effective on Nazario phishing (`53` `URL-SUSPICIOUS` and `4` `URL-MALICIOUS` signals) with `0` false positives on `CLEAN`.
- **AttachmentAnalyzer:** Low noise overall, but `1` critical false positive on `application/pgp-signature` (`EVAL-014`).
- **AuthProtocolsAnalyzer:** Offline historical corpora (2003–2007) lack modern `Authentication-Results` headers (`NOT_EVALUATED`), which was honestly reported without assuming `PASS`.

---

## 8. Explainability Assessment

- **Verdict Explanations:** `100 / 100` samples produced non-empty `verdict_summary` and `contributing_signals` matching the exact modules that fired.
- **Persisted Telemetry Agreement:** `100 / 100` persisted database records matched the live ingest response.
- **Honest Check Reporting:** Missing/offline SPF, DKIM, and DMARC checks were reported as `NOT_EVALUATED` / `INDETERMINATE` rather than `PASS`, and `CLEAN` summaries/guidance never promised guaranteed safety.

---

## 9. Limitations & Recommended Improvements

1. **Exempt Verified Mailing-List Headers from `FROM_RETURN_PATH_MISMATCH` / `SENDER_FROM_MISMATCH` Penalty:** When `List-Id` / `Precedence: list` headers are present without malicious URLs or attachments, downgrade envelope/Sender mismatches to informational.
2. **Exempt `application/pgp-signature` / `application/pkcs7-signature` from `.bin` Executable Flagging:** Prevent cryptographic signature MIME parts from triggering `MALICIOUS` attachment alerts.
3. **Integrate Module 7 (NLP/Content Heuristics) & Module 8 (Reputation Feeds):** Required to detect text-only spam and elevate corroborated phishing campaigns from `SUSPICIOUS` to `MALICIOUS`.
4. **Historical Corpus Age (2003–2007):** Corpora predate modern DMARC/DKIM deployment and modern SaaS phishing kits.

---

## 10. Sample-by-Sample Evaluation Results (`N = 100`)

| ID | Source Identifier | Ground Truth | Predicted | Score | Correct | Key Signals / Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| EVAL-001 | `easy_ham/00001.7c53336b37003a9286aba55d2945844c` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'spamassassin.taint.org' does no... |
| EVAL-002 | `easy_ham/00002.9c4069e25e1ef370c078db7ee85ff9ac` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'cu... |
| EVAL-003 | `easy_ham/00003.860e3c3cee1b42ead714c5c874fe25f7` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain '2u... |
| EVAL-004 | `easy_ham/00004.864220c5b6930b209cc287c361c99af1` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'tb.tf' does not match From doma... |
| EVAL-005 | `easy_ham/00005.bf27cdeaf0b8c4647ecd61b1d09da613` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'ee... |
| EVAL-006 | `easy_ham/00006.253ea2f9a9cc36fa0b1129b04b806608` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'sr... |
| EVAL-007 | `easy_ham/00007.37a8af848caae585af4fe35779656d55` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'sr... |
| EVAL-008 | `easy_ham/00008.5891548d921601906337dcf1ed8543cb` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'ee... |
| EVAL-009 | `easy_ham/00009.371eca25b0169ce5cb4f71d3e07b9e2d` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'sr... |
| EVAL-010 | `easy_ham/00010.145d22c053c1a0c410242e46c01635b3` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'example.sourceforge.net' does n... |
| EVAL-011 | `easy_ham/00011.fbcde1b4833bdbaaf0ced723edd6e355` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'example.sourceforge.net' does n... |
| EVAL-012 | `easy_ham/00012.48a387bc38d1316a6f6b49e8c2e43a03` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'example.sourceforge.net' does n... |
| EVAL-013 | `easy_ham/00013.81c34741dbed59c6dde50777e27e7ea3` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-014 | `easy_ham/00014.cb20e10b2bfcb8210a1c310798532a57` | CLEAN | MALICIOUS | 91.0 | NO | [ATTACHMENT-MALICIOUS] attachment_1.bin: High-risk executable file extension '.bin' detected; MIME mismatch... |
| EVAL-015 | `easy_ham/00015.4d7026347ba7478c9db04c70913e68fd` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-016 | `easy_ham/00016.ef397cef16f8041242e3b6560e168053` | CLEAN | SUSPICIOUS | 61.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'taint.org' does not match From domain 'dcu.ie'.... |
| EVAL-017 | `easy_ham/00017.08ef2d89f14cf7e2a458b80697eb1837` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'ba... |
| EVAL-018 | `easy_ham/00018.6fee38026193b5adde4b56892a6f14bc` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-019 | `easy_ham/00019.5322cb10d8819b39499924d852819c27` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'ba... |
| EVAL-020 | `easy_ham/00020.d10651e31fcb92630c6229ec773cfe26` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-021 | `easy_ham/00021.607c41268c5b0d66e81b58713a66d12c` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain '2u... |
| EVAL-022 | `easy_ham/00022.48098f942c31097d2ef605df44dd8593` | CLEAN | SUSPICIOUS | 61.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'linux.ie' does not match From domain 'tuatha.or... |
| EVAL-023 | `easy_ham/00023.e0e815ea1d7fd40e7e70b4c0035bef0c` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-024 | `easy_ham/00024.59c2cb781c60594315241e2b50ea70e2` | CLEAN | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoogroups.com' does not match From domain 'uc... |
| EVAL-025 | `easy_ham/00025.d685245bdc4444f44fa091e6620b20b3` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-026 | `easy_ham/00026.f9755fb0cee92676d7bd76d32bc5f50f` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-027 | `easy_ham/00027.4d456dd9ce0afde7629f94dc3034e0bb` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-028 | `easy_ham/00028.ddbae7c7b229813409ae50c47624ddb9` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-029 | `easy_ham/00029.56d4310a82386b76b9e771523d571e67` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-030 | `easy_ham/00030.cc78e84cd398ff4a2e9e287263de928f` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-031 | `easy_ham/00031.ac7e81ff64671b17569d2c6a66648bb2` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-032 | `easy_ham/00032.57e29a75bca42afb412fc68d5051aa20` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-033 | `easy_ham/00033.2ceb520d2c6500ccf24357f2ebdce618` | CLEAN | CLEAN | 0.0 | YES | No threat signals |
| EVAL-034 | `easy_ham/00034.1d56abea55f3c516d0ffdd4f1e8b883b` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-035 | `easy_ham/00035.9069e05ad40dd0f98cdae72072ee7186` | CLEAN | CLEAN | 0.0 | YES | No threat signals |
| EVAL-036 | `easy_ham/00036.719795e8d4670c6d8095274b18b59749` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-037 | `easy_ham/00037.5a7af2f7bd57a2f50b7cfa05d5e37c29` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-038 | `easy_ham/00038.cd457af47eb78d4b93c7d94043a43108` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-039 | `easy_ham/00039.be5e34dcebd922928045634015e3ed78` | CLEAN | SUSPICIOUS | 61.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'taint.org' does not match From domain 'eire.com... |
| EVAL-040 | `easy_ham/00040.eec48d76fbc04e9b98c3de0f59af97ac` | CLEAN | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-041 | `spam_2/00001.317e78fa8ee2f54cd4890fdc09ba8176` | SUSPICIOUS | SUSPICIOUS | 59.0 | YES | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'linux.ie' does not match From d... |
| EVAL-042 | `spam_2/00002.9438920e9a55591b18e60d1ed37d992b` | SUSPICIOUS | SUSPICIOUS | 57.0 | YES | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'juno.com' does not match From d... |
| EVAL-043 | `spam_2/00003.590eff932f8704d8b0fcbe69d023b54d` | SUSPICIOUS | SUSPICIOUS | 57.0 | YES | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'juno.com' does not match From d... |
| EVAL-044 | `spam_2/00004.bdcc075fa4beb5157b5dd6cd41d8887b` | SUSPICIOUS | SUSPICIOUS | 57.0 | YES | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'juno.com' does not match From d... |
| EVAL-045 | `spam_2/00005.ed0aba4d386c5e62bc737cf3f0ed9589` | SUSPICIOUS | SUSPICIOUS | 59.0 | YES | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'juno.com' does not match From domain 'pluriproj... |
| EVAL-046 | `spam_2/00006.3ca1f399ccda5d897fecb8c57669a283` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-047 | `spam_2/00007.acefeee792b5298f8fee175f9f65c453` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-048 | `spam_2/00008.ccf927a6aec028f5472ca7b9db9eee20` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-049 | `spam_2/00009.1e1a8cb4b57532ab38aa23287523659d` | SUSPICIOUS | SUSPICIOUS | 61.0 | YES | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoo.com' does not match From domain 'yahoo.co... |
| EVAL-050 | `spam_2/00010.2558d935f6439cb40d3acb8b8569aa9b` | SUSPICIOUS | SUSPICIOUS | 59.0 | YES | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'xent.com' does not match From d... |
| EVAL-051 | `spam_2/00011.bd8c904d9f7b161a813d222230214d50` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-052 | `spam_2/00012.cb9c9f2a25196f5b16512338625a85b4` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-053 | `spam_2/00013.372ec9dc663418ca71f7d880a76f117a` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-054 | `spam_2/00014.13574737e55e51fe6737a475b88b5052` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-055 | `spam_2/00015.206d5a5d1d34272ae32fc286788fdf55` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-056 | `spam_2/00016.4fb07c8dff1a5a2b4889dc5024c55023` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-057 | `spam_2/00017.6430f3b8dedf51ba3c3fcb9304e722e7` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-058 | `spam_2/00018.336cb9e7b0358594cf002e7bf669eaf5` | SUSPICIOUS | SUSPICIOUS | 47.0 | YES | [URL-SUSPICIOUS] http://213.139.76.100/PHP/remove.php: [IP_HOST_PUBLIC] Host uses raw public IP address: 21... |
| EVAL-059 | `spam_2/00019.86ce6f6c2e9f4ae0415860fecdf055db` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-060 | `spam_2/00020.7d36d16fd2be07c4f6a5616590cdea07` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-061 | `spam_2/00021.07d9ab534bbfba9020145659008a3a14` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-062 | `spam_2/00022.be66c630a142f0d862c2294a2d911ce1` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-063 | `spam_2/00023.5bec0fc32cfc42c9cc5c941d94258567` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-064 | `spam_2/00024.621bea2c6e0ebb2eb7ac00a38dfe6b00` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-065 | `spam_2/00025.9054470cb5193db2955a4d4a003698d6` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-066 | `spam_2/00026.c62c9f08db4ee1b99626dbae575008fe` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-067 | `spam_2/00027.b7b61e4624a29097cf55b578089c6110` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-068 | `spam_2/00028.60393e49c90f750226bee6381eb3e69d` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-069 | `spam_2/00029.cc0c62b49c1df0ad08ae49a7e1904531` | SUSPICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-070 | `spam_2/00030.b360f27c098b3ab5cff96433e7963d4a` | SUSPICIOUS | SUSPICIOUS | 57.0 | YES | [IDENTITY-HEADER-INTEGRITY] MALFORMED_SENDER_ADDRESS: Sender address '<>' does not conform to RFC 5322 mail... |
| EVAL-071 | `phishing3.mbox#msg_0` | MALICIOUS | SUSPICIOUS | 47.0 | NO | [URL-SUSPICIOUS] http://202.99.223.139/rpm/: [IP_HOST_PUBLIC] Host uses raw public IP address: 202.99.223.139 |
| EVAL-072 | `phishing3.mbox#msg_1` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://signin.ebay.com/aw-cgi/eBayISAPI.dll?SignIn&ssPageName=h:h:sin:US: [SUSPICIOUS_FILE... |
| EVAL-073 | `phishing3.mbox#msg_2` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://signin.ebay.com//aw-cgi/eBayISAPI.dll?SignIn&ssPageName=h:h:sin:US: [SUSPICIOUS_FIL... |
| EVAL-074 | `phishing3.mbox#msg_3` | MALICIOUS | SUSPICIOUS | 65.0 | NO | [URL-SUSPICIOUS] http://218.55.77.130: [IP_HOST_PUBLIC] Host uses raw public IP address: 218.55.77.130; [UR... |
| EVAL-075 | `phishing3.mbox#msg_4` | MALICIOUS | SUSPICIOUS | 65.0 | NO | [URL-SUSPICIOUS] http://218.55.77.130: [IP_HOST_PUBLIC] Host uses raw public IP address: 218.55.77.130; [UR... |
| EVAL-076 | `phishing3.mbox#msg_5` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://www.guruavi.com/.www.paypal.com/cgi-bin/webscrcmd_login.php: [SUSPICIOUS_FILE_EXT] ... |
| EVAL-077 | `phishing3.mbox#msg_6` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://paypal.com.login-user1616.info/webscr.php?cmd=LogIn: [SUBDOMAIN_BRAND_IMPERSONATION... |
| EVAL-078 | `phishing3.mbox#msg_7` | MALICIOUS | SUSPICIOUS | 63.0 | NO | [URL-SUSPICIOUS] http://www.paypal.com/cgi-bin/webscr?cmd=p/gen/ua/policy_privacy-outside: [SUSPICIOUS_QUER... |
| EVAL-079 | `phishing3.mbox#msg_8` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://hombeam.vosn.net/~fred/Security-Measures/webscr.php?cmd=LogIn: [SUSPICIOUS_QUERY_PA... |
| EVAL-080 | `phishing3.mbox#msg_9` | MALICIOUS | SUSPICIOUS | 47.0 | NO | [URL-SUSPICIOUS] http://219.235.0.9/.../st/: [IP_HOST_PUBLIC] Host uses raw public IP address: 219.235.0.9 |
| EVAL-081 | `phishing3.mbox#msg_10` | MALICIOUS | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'mail.example.com' does not matc... |
| EVAL-082 | `phishing3.mbox#msg_11` | MALICIOUS | MALICIOUS | 89.0 | YES | [URL-MALICIOUS] http://212.217.13.131/class/helper/.onlinebanking.lasallebank.com/index.htm: [IP_HOST_PUBLI... |
| EVAL-083 | `phishing3.mbox#msg_12` | MALICIOUS | SUSPICIOUS | 65.0 | NO | [URL-SUSPICIOUS] http://vds-364315.amen-pro.com/www.paypal.com/cgi-bin/webscrcmd_login.php: [SUSPICIOUS_FIL... |
| EVAL-084 | `phishing3.mbox#msg_13` | MALICIOUS | CLEAN | 0.0 | NO | No threat signals |
| EVAL-085 | `phishing3.mbox#msg_14` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://211.57.14.15/.cgi-bin/www.fcu.gov/fcu/update_card.htm: [IP_HOST_PUBLIC] Host uses r... |
| EVAL-086 | `phishing3.mbox#msg_15` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://219.235.0.9/.../st/: [IP_HOST_PUBLIC] Host uses raw public IP address: 219.235.0.9;... |
| EVAL-087 | `phishing3.mbox#msg_16` | MALICIOUS | SUSPICIOUS | 63.0 | NO | [URL-SUSPICIOUS] http://217.172.181.26/.ws2/login.html?MfcISAPICommand=SignInFPP&UsingSSL=1&email=&: [IP_HO... |
| EVAL-088 | `phishing3.mbox#msg_17` | MALICIOUS | SUSPICIOUS | 65.0 | NO | [URL-SUSPICIOUS] http://http://www.r88r.net/welcome/C:\Documents and Settings\Mastar\Local Settings\Temp\da... |
| EVAL-089 | `phishing3.mbox#msg_18` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://200.60.235.177/.NCUA/update.htm: [IP_HOST_PUBLIC] Host uses raw public IP address: ... |
| EVAL-090 | `phishing3.mbox#msg_19` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://200.60.235.177/.NCUA/update.htm: [IP_HOST_PUBLIC] Host uses raw public IP address: ... |
| EVAL-091 | `phishing3.mbox#msg_20` | MALICIOUS | MALICIOUS | 89.0 | YES | [URL-MALICIOUS] http://202.145.52.165/.www.lasallebank.com/: [IP_HOST_PUBLIC] Host uses raw public IP addre... |
| EVAL-092 | `phishing3.mbox#msg_21` | MALICIOUS | MALICIOUS | 89.0 | YES | [URL-MALICIOUS] http://202.145.52.165/.www.lasallebank.com/: [IP_HOST_PUBLIC] Host uses raw public IP addre... |
| EVAL-093 | `phishing3.mbox#msg_22` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [IDENTITY-MISMATCH] FROM_REPLYTO_MISMATCH: Reply-To domain 'yahoo.com' does not match From domain 'bankofth... |
| EVAL-094 | `phishing3.mbox#msg_23` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://www.paypal.com/cgi-bin/webscr?cmd=_home: [SUSPICIOUS_QUERY_PARAM] Suspicious comman... |
| EVAL-095 | `phishing3.mbox#msg_24` | MALICIOUS | SUSPICIOUS | 61.0 | NO | [URL-SUSPICIOUS] http://www.paypal.com/cgi-bin/webscr?cmd=_home: [SUSPICIOUS_QUERY_PARAM] Suspicious comman... |
| EVAL-096 | `phishing3.mbox#msg_25` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://202.112.24.18:8081/: [IP_HOST_PUBLIC] Host uses raw public IP address: 202.112.24.1... |
| EVAL-097 | `phishing3.mbox#msg_26` | MALICIOUS | MALICIOUS | 89.0 | YES | [URL-MALICIOUS] http://202.134.124.214/.cgi-bin/www.lasallebank.com/index.php: [IP_HOST_PUBLIC] Host uses r... |
| EVAL-098 | `phishing3.mbox#msg_27` | MALICIOUS | SUSPICIOUS | 47.0 | NO | [URL-SUSPICIOUS] http://218.90.237.61:680/rock/st/: [IP_HOST_PUBLIC] Host uses raw public IP address: 218.9... |
| EVAL-099 | `phishing3.mbox#msg_28` | MALICIOUS | SUSPICIOUS | 59.0 | NO | [URL-SUSPICIOUS] http://218.90.237.61:680/rock/st/: [IP_HOST_PUBLIC] Host uses raw public IP address: 218.9... |
| EVAL-100 | `phishing3.mbox#msg_29` | MALICIOUS | SUSPICIOUS | 57.0 | NO | [IDENTITY-MISMATCH] FROM_RETURN_PATH_MISMATCH: Observed Return-Path domain 'mail.example.com' does not matc... |