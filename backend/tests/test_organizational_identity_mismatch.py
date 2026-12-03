"""Regression tests for Organizational Identity Mismatch detection and RiskEngine integration."""

import pytest
from app.modules.contracts import (
    AttachmentAnalysisResult,
    AttachmentFinding,
    AuthProtocolsResult,
    EmailAddress,
    ParsedEmail,
    ProtocolStatus,
    UrlAnalysisResult,
    UrlRiskSeverity,
)
from app.modules.identity.analyzer import SenderIdentityAnalyzer
from app.modules.identity.config import IdentityAnalysisConfig, OrganizationProfile
from app.modules.risk_engine.engine import RiskEngine


def _make_email(
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    display_name: str | None = None,
) -> ParsedEmail:
    from_domain = from_addr.split("@")[-1]
    to_domain = to_addr.split("@")[-1]
    return ParsedEmail(
        subject=subject,
        from_sender=EmailAddress(
            raw=from_addr,
            display_name=display_name,
            address=from_addr,
            domain=from_domain,
        ),
        return_path=from_addr,
        to_recipients=[
            EmailAddress(raw=to_addr, address=to_addr, domain=to_domain)
        ],
        body_extracted_text=body,
    )


def _upes_profile_config() -> IdentityAnalysisConfig:
    return IdentityAnalysisConfig(
        organization_profiles=[
            OrganizationProfile(
                organization_name="UPES",
                organization_identifiers=["upes", "upes placement", "career services"],
                official_domains=["upes.ac.in", "stu.upes.ac.in"],
                approved_partner_domains=["internshala.com", "superset.com"],
            )
        ]
    )


@pytest.mark.asyncio
async def test_legitimate_internal_email_is_clean():
    """Official internal email from upes.ac.in to stu.upes.ac.in produces no mismatch."""
    email = _make_email(
        from_addr="placement@upes.ac.in",
        to_addr="student@stu.upes.ac.in",
        subject="Official Notice: Summer Academic Internship",
        body="Dear Student, this is the official notice for students of UPES.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, config=_upes_profile_config())
    assert not any(f.indicator == "ORGANIZATIONAL_IDENTITY_MISMATCH" for f in id_res.findings)

    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "CLEAN"
    assert score == 0.0


@pytest.mark.asyncio
async def test_unexplained_external_sender_claiming_org_is_suspicious():
    """External sender (sageuniversity.in) claiming UPES official notice is flagged SUSPICIOUS."""
    email = _make_email(
        from_addr="22adv3cse0199@sageuniversity.in",
        to_addr="rahul.18095@stu.upes.ac.in",
        subject="[Final Updated List With Internship ID] : Academic Internship, 2026-27(With NOC & Credentials)",
        body="[Final Enrollment Notice for UPES (STUDENTS)] Dear Student, official notice for students of UPES.",
    )
    # Works both with explicit OrganizationProfile and with default dynamic config
    for cfg in (_upes_profile_config(), IdentityAnalysisConfig()):
        id_res = await SenderIdentityAnalyzer().analyze(email, config=cfg)
        mismatch = [f for f in id_res.findings if f.indicator == "ORGANIZATIONAL_IDENTITY_MISMATCH"]
        assert len(mismatch) == 1
        assert "does not prove fraud" in mismatch[0].description.lower()

        score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
        assert tier.value == "SUSPICIOUS"
        assert score >= 55.0


@pytest.mark.asyncio
async def test_approved_external_partner_is_allowed():
    """Approved external partner domain (internshala.com) is not flagged as mismatch."""
    email = _make_email(
        from_addr="alerts@internshala.com",
        to_addr="student@stu.upes.ac.in",
        subject="Official Notice: UPES Internship Opportunities",
        body="Dear Student, curated internship opportunities for students of UPES.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, config=_upes_profile_config())
    assert not any(f.indicator == "ORGANIZATIONAL_IDENTITY_MISMATCH" for f in id_res.findings)


@pytest.mark.asyncio
async def test_harmless_attachment_cannot_cancel_identity_mismatch():
    """A SAFE PDF attachment must never cancel or reduce an organizational mismatch threat."""
    email = _make_email(
        from_addr="22adv3cse0199@sageuniversity.in",
        to_addr="rahul.18095@stu.upes.ac.in",
        subject="Academic Internship NOC & Merit List",
        body="Official notice for students of UPES.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, config=_upes_profile_config())
    safe_att = AttachmentAnalysisResult(
        analysis_status="COMPLETED",
        highest_severity="SAFE",
        findings=[
            AttachmentFinding(
                filename="UPES ( UPDATED MERIT LIST ).pdf",
                severity="SAFE",
                file_extension=".pdf",
                declared_type="application/pdf",
                detected_mime="application/pdf",
                sha256_hash="0" * 64,
                details="Valid PDF signature.",
            )
        ],
    )
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, attachment_result=safe_att)
    assert tier.value == "SUSPICIOUS"
    assert score >= 55.0


@pytest.mark.asyncio
async def test_suspicious_sender_with_dangerous_attachment_elevates_to_malicious():
    """Organizational mismatch combined with a MALICIOUS attachment elevates to MALICIOUS."""
    email = _make_email(
        from_addr="22adv3cse0199@sageuniversity.in",
        to_addr="rahul.18095@stu.upes.ac.in",
        subject="Academic Internship NOC & Merit List",
        body="Official notice for students of UPES.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, config=_upes_profile_config())
    mal_att = AttachmentAnalysisResult(
        analysis_status="COMPLETED",
        highest_severity="MALICIOUS",
        findings=[
            AttachmentFinding(
                filename="UPES_NOC.pdf.exe",
                severity="MALICIOUS",
                file_extension=".exe",
                declared_type="application/octet-stream",
                detected_mime="application/x-dosexec",
                sha256_hash="f" * 64,
                details="Disguised PE executable.",
            )
        ],
    )
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, attachment_result=mal_att)
    assert tier.value == "MALICIOUS"
    assert score >= 85.0


@pytest.mark.asyncio
async def test_dkim_and_dmarc_pass_do_not_clear_organizational_mismatch():
    """Passing DKIM/DMARC on sender's own domain must not clear organizational mismatch."""
    email = _make_email(
        from_addr="22adv3cse0199@sageuniversity.in",
        to_addr="rahul.18095@stu.upes.ac.in",
        subject="Academic Internship Official Notice",
        body="Official notice for students of UPES.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, config=_upes_profile_config())
    auth_res = AuthProtocolsResult(
        analysis_status="COMPLETED",
        spf_status=ProtocolStatus.SOFTFAIL,
        dkim_status=ProtocolStatus.PASS,
        dmarc_status=ProtocolStatus.PASS,
    )
    score, tier, _, assessment = RiskEngine().evaluate(identity_result=id_res, auth_result=auth_res)
    assert tier.value == "SUSPICIOUS"
    assert score >= 55.0
    assert any("AUTH-SPF-SOFTFAIL" in s for s in assessment["contributing_signals"])


def test_spf_softfail_alone_does_not_declare_malicious():
    """SPF SoftFail alone without other threats must not automatically mark email MALICIOUS."""
    auth_res = AuthProtocolsResult(
        analysis_status="COMPLETED",
        spf_status=ProtocolStatus.SOFTFAIL,
        dkim_status=ProtocolStatus.PASS,
        dmarc_status=ProtocolStatus.PASS,
    )
    score, tier, _, assessment = RiskEngine().evaluate(auth_result=auth_res)
    assert tier.value != "MALICIOUS"
    assert any("AUTH-SPF-SOFTFAIL" in s for s in assessment["contributing_signals"])
