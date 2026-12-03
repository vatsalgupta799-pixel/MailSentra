"""Explainable Social-Engineering & Suspicious Content Context Analyzer (Module 7 Baseline).

Detects corroborated social-engineering, credential harvesting, password-reset impersonation,
BEC/urgent payment requests, fake academic/internship lures, deceptive attachment instructions,
and suspicious forwarded/HTML-only patterns without relying on single-keyword triggers.
Never classifies text-only content as MALICIOUS on its own.
"""

import re
from typing import Any, Dict, List, Tuple
from app.modules.contracts import ParsedEmail

_CREDENTIAL_PATTERNS: Tuple[str, ...] = (
    r"\b(?:verify|confirm|update|validate|re-enter|reactivate)\s+(?:your\s+)?(?:account|password|pin|otp|ssn|credit\s*card|bank\s*account|login|credentials|ebay|paypal)\b",
    r"\b(?:enter|submit|provide|share)\s+(?:your\s+)?(?:password|otp|pin|passcode|ssn|cvv|routing\s+number|bank\s+details)\b",
    r"\b(?:unauthorized|unusual|suspicious)\s+(?:login|sign-in|activity)\s+(?:attempt|detected)\b",
    r"\baccount\s+(?:has\s+been\s+)?(?:suspended|locked|restricted|compromised|limited|deactivated)\b",
)

_PASSWORD_RESET_IMPERSONATION_PATTERNS: Tuple[str, ...] = (
    r"\breset\s+your\s+password\s+(?:immediately|now|within\s+24\s+hours)\b",
    r"\bpassword\s+(?:will\s+)?expire\s+(?:today|in\s+\d+\s+hours)\b",
)

_FINANCIAL_COERCION_PATTERNS: Tuple[str, ...] = (
    r"\b(?:urgent\s+wire\s+transfer|wire\s+funds|western\s+union|moneygram|buy\s+gift\s+cards)\b",
    r"\b(?:updated\s+bank\s+(?:account|details)|change\s+of\s+payment\s+instructions)\b",
    r"\b(?:uncollected\s+judicial\s+judg?ment|inheritance\s+fund|lottery\s+winner|unclaimed\s+funds)\b",
    r"\b(?:earning\s+potential|gain\s+major\s+cash|guaranteed\s+(?:income|profit|cash)|free\s+casino)\b",
    r"\b(?:\$[0-9,]+(?:\s*-\s*\$?[0-9,]+)?\s*\+?\s*(?:yearly|weekly|per\s+week|per\s+month))\b",
    r"\b(?:stock\s+has\s+[\"']?wow[\"']?\s+factor|ten\s+times\s+faster\s+than\s+the\s+world\s+economy|hot\s+stock\s+pick)\b",
)

_ACADEMIC_OR_INTERNSHIP_LURE_PATTERNS: Tuple[str, ...] = (
    r"\b(?:final\s+enrollment\s+notice|merit\s+list|with\s+noc\s*&\s*credentials)\b",
    r"\b(?:internship\s+registration\s+fee|scholarship\s+disbursement\s+fee|pay\s+to\s+confirm\s+(?:seat|internship))\b",
)

_DECEPTIVE_ATTACHMENT_PATTERNS: Tuple[str, ...] = (
    r"\b(?:open|download|view)\s+the\s+attached\s+(?:html|document|invoice|file|form)\s+to\s+(?:verify|view|sign\s+in|claim)\b",
    r"\b(?:enable\s+(?:macros|content|editing)\s+to\s+view)\b",
)

_URGENCY_PATTERNS: Tuple[str, ...] = (
    r"\b(?:act\s+now|immediate\s+action\s+required|within\s+24\s+hours|final\s+(?:warning|notice)|respond\s+immediately)\b",
    r"\b(?:limited\s+time\s+only|do\s+not\s+delay|urgent\s+response\s+needed)\b",
)

_DECEPTIVE_CONTEXT_PATTERNS: Tuple[str, ...] = (
    r"\b(?:toll\s+free:\s*1-8\d{2}|remove\s+from\s+(?:our\s+)?(?:mailing|list)\s+click)\b",
    r"\b(?:100%\s+free|risk\s+free\s+trial|no\s+credit\s+check|viagra|cialis|weight\s+loss\s+pill)\b",
)

# Contextual BEC Detection Axes (require >= 2 distinct axes to fire)
_BEC_FINANCIAL_ACTION_PATTERNS: Tuple[str, ...] = (
    r"\bwire\s+(?:\$?[0-9,]+|funds|transfer|payment)\b",
    r"\b(?:remittance|banking|routing|bank\s+account|ach\s+account)\s+(?:coordinates|instructions|details|number|update|modification)\b",
    r"\b(?:update|change|redirect|route)\s+(?:our\s+|my\s+(?:next\s+)?)?(?:payroll|direct\s+deposit|ach\s+account(?:\s+details)?|bank(?:ing)?\s+(?:details|account|routing|coordinates)|payment\s+(?:instructions|method))\b",
    r"\b(?:direct\s+deposit\s+account\s+change|new\s+(?:checking|ach)\s+account(?:\s+details)?)\b",
    r"\b(?:escrow\s+account|ach\s+transfer|(?:buy|purchase)\s+(?:[a-z0-9\$]+\s+){0,3}(?:gift\s+)?cards?|(?:apple|google\s+play|steam|itunes|amazon)\s+(?:gift\s+)?cards?)\b",
    r"\b(?:urgent\s+(?:wire|payment|invoice\s+settlement|financial\s+approval)|pending\s+invoices?\s+to\s+account)\b",
    r"\b(?:execute|release|expedite|authorize|process|sign\s+off\s+on)\s+(?:the\s+|attached\s+|emergency\s+)?(?:payment|consultant\s+invoice|wire|transfer|settlement|po-[a-z0-9-]+)\b",
    r"\b(?:confidential\s+(?:emergency\s+)?(?:student\s+relief\s+)?disbursement|disbursement\s+of\s+\$?[0-9,]+)\b",
)

_BEC_BYPASS_OR_SECRECY_PATTERNS: Tuple[str, ...] = (
    r"\b(?:do\s+not\s+call|don'?t\s+call|cannot\s+take\s+calls?|unable\s+to\s+speak|in\s+(?:a\s+)?(?:closed\s+sessions?|board\s+meeting|meetings?\s+all\s+day))\b",
    r"\b(?:bypass|skip|waive)\s+(?:(?:normal|standard|the)\s+)?(?:approval|verification|process|procedure)\b",
    r"\b(?:handle\s+(?:this\s+)?discreetly|strictly\s+between\s+us|keep\s+this\s+confidential|do\s+not\s+(?:discuss|share|mention))\b",
    r"\bconfidential\s+(?:acquisition|matter|transfer|project)\b",
)

_BEC_AUTHORITY_OR_PRESSURE_PATTERNS: Tuple[str, ...] = (
    r"\b(?:ceo|cfo|president|managing\s+director|executive\s+leadership|vice\s+president)\b",
    r"\b(?:before\s+end\s+of\s+day|by\s+eod|as\s+soon\s+as\s+this\s+is\s+completed|urgently\s+needed)\b",
)

_BEC_CONFIDENTIAL_DATA_PATTERNS: Tuple[str, ...] = (
    r"\b(?:w-?2\s+(?:forms?|copies|statements?|files?)|employee\s+(?:tax|payroll|salary)\s+(?:records?|list|data|file)|confidential\s+client\s+list)\b",
)


def _find_first_match(patterns: Tuple[str, ...], text: str) -> str:
    for p in patterns:
        m = re.search(p, text)
        if m:
            return m.group(0)
    return ""


class ContentSocialEngineeringAnalyzer:
    """Deterministic, explainable heuristic baseline for suspicious message context."""

    def analyze_sync(self, parsed_email: ParsedEmail) -> Dict[str, Any]:
        subject = (parsed_email.subject or "").strip()
        plain_part = (parsed_email.body_plain or "").strip()
        extracted_part = (parsed_email.body_extracted_text or "").strip()
        if plain_part and extracted_part and extracted_part != plain_part:
            body = f"{plain_part}\n{extracted_part}"[:6000]
        else:
            body = (plain_part or extracted_part)[:6000]
        combined = f"{subject}\n{body}".lower()

        findings: List[Dict[str, str]] = []
        matched_categories: List[str] = []

        if any(re.search(p, combined) for p in _CREDENTIAL_PATTERNS):
            matched_categories.append("CREDENTIAL_SOLICITATION")
            findings.append({
                "indicator": "CREDENTIAL_OR_ACCOUNT_SOLICITATION",
                "severity": "SUSPICIOUS",
                "description": "Message text contains credential verification, sensitive PII request, or account-restriction coercion language.",
            })

        if any(re.search(p, combined) for p in _PASSWORD_RESET_IMPERSONATION_PATTERNS):
            matched_categories.append("PASSWORD_RESET_URGENCY")
            findings.append({
                "indicator": "PASSWORD_RESET_COERCION",
                "severity": "SUSPICIOUS",
                "description": "Message text pressures the recipient to reset a password immediately.",
            })

        if any(re.search(p, combined) for p in _FINANCIAL_COERCION_PATTERNS):
            matched_categories.append("FINANCIAL_SOLICITATION")
            findings.append({
                "indicator": "SUSPICIOUS_FINANCIAL_OR_ADVANCE_FEE_CLAIM",
                "severity": "SUSPICIOUS",
                "description": "Message text contains urgent payment/wire transfer, advance-fee, or speculative payout claims.",
            })

        if any(re.search(p, combined) for p in _ACADEMIC_OR_INTERNSHIP_LURE_PATTERNS):
            matched_categories.append("ACADEMIC_OR_INTERNSHIP_LURE")
            findings.append({
                "indicator": "SUSPICIOUS_ACADEMIC_OR_INTERNSHIP_FRAMING",
                "severity": "SUSPICIOUS",
                "description": "Message text uses urgent internship, merit list, or fee/credential framing.",
            })

        if any(re.search(p, combined) for p in _DECEPTIVE_ATTACHMENT_PATTERNS):
            matched_categories.append("DECEPTIVE_ATTACHMENT_INSTRUCTION")
            findings.append({
                "indicator": "DECEPTIVE_ATTACHMENT_INSTRUCTION",
                "severity": "SUSPICIOUS",
                "description": "Message text instructs the recipient to open an attached file or enable macros to verify/view.",
            })

        if any(re.search(p, combined) for p in _URGENCY_PATTERNS):
            matched_categories.append("URGENCY_COERCION")
            findings.append({
                "indicator": "HIGH_PRESSURE_URGENCY_FRAMING",
                "severity": "INFO",
                "description": "Message text uses time-pressured urgency framing.",
            })

        if any(re.search(p, combined) for p in _DECEPTIVE_CONTEXT_PATTERNS):
            matched_categories.append("BULK_SOLICITATION_MARKER")
            findings.append({
                "indicator": "UNSOLICITED_BULK_SOLICITATION_PATTERN",
                "severity": "INFO",
                "description": "Message text exhibits unsolicited bulk/promotional solicitation markers.",
            })

        subj_lower = subject.lower()
        is_stub_html = (
            subj_lower in {"fw:", "re:", "fwd:", ""}
            and bool(parsed_email.body_html)
            and len((parsed_email.body_plain or "").strip()) < 20
        )
        if is_stub_html:
            matched_categories.append("STUB_SUBJECT_HTML_ONLY")
            findings.append({
                "indicator": "GENERIC_STUB_SUBJECT_HTML_ONLY",
                "severity": "INFO",
                "description": "Email uses a generic/empty subject ('FW:'/'RE:') with an HTML-only payload.",
            })

        # Multi-axis contextual BEC detection (requires financial/data action + >= 2 BEC axes total)
        bec_axes: List[Tuple[str, str]] = []
        fin_match = _find_first_match(_BEC_FINANCIAL_ACTION_PATTERNS, combined)
        if fin_match:
            bec_axes.append(("FINANCIAL_OR_PAYMENT_ACTION", fin_match))
        data_match = _find_first_match(_BEC_CONFIDENTIAL_DATA_PATTERNS, combined)
        if data_match:
            bec_axes.append(("CONFIDENTIAL_DATA_SOLICITATION", data_match))
        bypass_match = _find_first_match(_BEC_BYPASS_OR_SECRECY_PATTERNS, combined)
        if bypass_match:
            bec_axes.append(("VERIFICATION_BYPASS_OR_SECRECY", bypass_match))
        auth_match = _find_first_match(_BEC_AUTHORITY_OR_PRESSURE_PATTERNS, combined)
        if auth_match:
            bec_axes.append(("AUTHORITY_OR_DEADLINE_PRESSURE", auth_match))

        has_bec_action = bool(fin_match or data_match)
        if has_bec_action and len(bec_axes) >= 2:
            matched_categories.append("BEC_CONTEXTUAL_SOCIAL_ENGINEERING")
            axis_summary = ", ".join(f"{name} ('{snippet}')" for name, snippet in bec_axes)
            findings.append({
                "indicator": "BEC_MULTI_AXIS_SOCIAL_ENGINEERING",
                "severity": "MEDIUM",
                "description": (
                    f"Contextual Business Email Compromise (BEC) pattern detected across "
                    f"{len(bec_axes)} independent axes: {axis_summary}."
                ),
            })

        # Require corroborated evidence (avoid flagging ordinary single-phrase newsletters/account emails)
        is_suspicious = (
            len(matched_categories) >= 2
            or "BEC_CONTEXTUAL_SOCIAL_ENGINEERING" in matched_categories
            or ("FINANCIAL_SOLICITATION" in matched_categories and "???" in subject)
        )

        return {
            "analysis_status": "COMPLETED",
            "is_suspicious": is_suspicious,
            "matched_categories": matched_categories,
            "findings": findings,
        }
