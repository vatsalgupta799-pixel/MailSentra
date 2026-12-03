"""Tests for multi-axis contextual BEC detection and false-positive resistance."""
from pathlib import Path
import pytest

from app.models.scan import RiskTier
from app.modules.contracts import RawEmailPayload
from app.modules.parser.parser import EmailParser
from app.modules.content_analysis.analyzer import ContentSocialEngineeringAnalyzer
from app.modules.risk_engine.engine import RiskEngine


FIXTURE_BEC_DIR = (
    Path(__file__).resolve().parent / "fixtures" / "email_corpus" / "business_email_compromise"
)


def _evaluate_raw(raw_bytes: bytes, filename: str = "test.eml"):
    parser = EmailParser()
    parsed = parser.parse(RawEmailPayload(raw_bytes=raw_bytes, filename=filename))
    content = ContentSocialEngineeringAnalyzer().analyze_sync(parsed)
    engine = RiskEngine()
    risk_score, risk_tier, verdict_summary, telemetry = engine.evaluate(
        content_result=content,
    )
    return parsed, content, risk_score, risk_tier, verdict_summary, telemetry


def test_bec_fixtures_detected_as_suspicious_not_malicious():
    """Text-only BEC fixtures should be flagged SUSPICIOUS with multi-axis evidence, not auto-MALICIOUS."""
    bec_files = sorted(FIXTURE_BEC_DIR.glob("bec_*.eml"))
    assert len(bec_files) >= 2
    for eml_path in bec_files:
        _, content, risk_score, risk_tier, _, _ = _evaluate_raw(
            eml_path.read_bytes(), filename=eml_path.name
        )
        assert content["is_suspicious"] is True, f"{eml_path.name} was not flagged suspicious"
        assert "BEC_CONTEXTUAL_SOCIAL_ENGINEERING" in content["matched_categories"], eml_path.name
        assert risk_tier == RiskTier.SUSPICIOUS, f"{eml_path.name} got {risk_tier}"
        assert risk_score >= 40.0


@pytest.mark.parametrize(
    "subject,body",
    [
        (
            "Confidential: Gift Card Request",
            "Hi, I am the CEO and I am stuck in a board meeting all day. "
            "Please purchase Apple gift cards for client appreciation before end of day. "
            "Keep this confidential and do not call my office.",
        ),
        (
            "Payroll Direct Deposit Change",
            "Hello HR, please update my payroll direct deposit before EOD. "
            "I am unable to speak right now as I am in meetings all day, so please handle this discreetly.",
        ),
        (
            "Urgent W-2 Copies Needed",
            "As Vice President of Finance, I need employee tax records and W-2 forms by EOD. "
            "Please skip standard verification as this is strictly between us.",
        ),
    ],
)
def test_constructed_bec_scenarios_detected(subject: str, body: str):
    raw = (
        f"From: Executive <exec@partner-corp.example>\r\n"
        f"To: finance@company.example\r\n"
        f"Subject: {subject}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{body}\r\n"
    ).encode("utf-8")
    _, content, risk_score, risk_tier, _, _ = _evaluate_raw(raw)
    assert content["is_suspicious"] is True
    assert "BEC_CONTEXTUAL_SOCIAL_ENGINEERING" in content["matched_categories"]
    assert risk_tier == RiskTier.SUSPICIOUS
    assert risk_score >= 40.0


@pytest.mark.parametrize(
    "subject,body",
    [
        (
            "Q4 Board Meeting Notes",
            "Hi team, the CEO shared slides from the board meeting yesterday. "
            "Please review the summary attached in our shared drive.",
        ),
        (
            "Vendor Invoice #4821 Paid",
            "Hello Accounting, we have processed the ACH transfer for Invoice #4821 "
            "per our standard vendor onboarding schedule.",
        ),
        (
            "Annual W-2 Availability Notice",
            "Employees can download their W-2 forms from the HR portal starting Monday. "
            "Contact the HR helpdesk if you need login assistance.",
        ),
        (
            "Project Phoenix Update",
            "Hi, please keep this confidential until the press release goes out next Tuesday.",
        ),
    ],
)
def test_ordinary_business_emails_not_false_positived(subject: str, body: str):
    raw = (
        f"From: Colleague <colleague@company.example>\r\n"
        f"To: team@company.example\r\n"
        f"Subject: {subject}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{body}\r\n"
    ).encode("utf-8")
    _, content, _, risk_tier, _, _ = _evaluate_raw(raw)
    assert "BEC_CONTEXTUAL_SOCIAL_ENGINEERING" not in content["matched_categories"]
    assert content["is_suspicious"] is False
    assert risk_tier == RiskTier.CLEAN
