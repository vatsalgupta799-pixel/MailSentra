"""Phase 2 security hardening & detection enhancement regression tests."""

import pytest
from app.modules.attachment_analysis.analyzer import AttachmentAnalyzer
from app.modules.content_analysis.analyzer import ContentSocialEngineeringAnalyzer
from app.modules.contracts import (
    AttachmentMetadata,
    EmailAddress,
    EmailHeader,
    ParsedEmail,
    UrlRiskSeverity,
)
from app.modules.identity.analyzer import SenderIdentityAnalyzer
from app.modules.risk_engine.engine import RiskEngine
from app.modules.url_analysis.analyzer import UrlAnalyzer
from app.modules.url_analysis.reputation import OfflineReputationProvider


@pytest.mark.asyncio
async def test_p0_forged_single_list_id_cannot_bypass_return_path_mismatch():
    """Forging a single List-Id header matching attacker Return-Path MUST still flag SUSPICIOUS."""
    email = ParsedEmail(
        subject="Urgent Account Action",
        from_sender=EmailAddress(raw="billing@trusted-bank.com", address="billing@trusted-bank.com", domain="trusted-bank.com"),
        return_path="bounce@attacker-relay.xyz",
        headers=[EmailHeader(name="List-Id", value="<news.attacker-relay.xyz>")],
        body_extracted_text="Please review your billing statement.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"
    assert score >= 55.0
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


@pytest.mark.asyncio
async def test_p0_protected_brand_cannot_use_mailing_list_exemption():
    """Protected commercial brands (e.g. paypal.com) never receive mailing-list envelope exemption."""
    email = ParsedEmail(
        subject="PayPal Monthly Digest",
        from_sender=EmailAddress(raw="service@paypal.com", address="service@paypal.com", domain="paypal.com"),
        return_path="bounce@list-relay.org",
        headers=[
            EmailHeader(name="List-Id", value="<digest.list-relay.org>"),
            EmailHeader(name="List-Unsubscribe", value="<https://list-relay.org/unsub>"),
            EmailHeader(name="Precedence", value="list"),
        ],
        body_extracted_text="Digest content.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


def test_p0_valid_asn1_der_pkcs7_signature_is_safe():
    """Structurally valid ASN.1 DER ContentInfo with PKCS#7 signedData OID is SAFE."""
    inner = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\xa0\x05\x30\x03\x02\x01\x01"
    der_pkcs7 = bytes([0x30, len(inner)]) + inner
    att = AttachmentMetadata(
        filename="smime.p7s",
        original_filename="smime.p7s",
        content_type="application/pkcs7-signature",
        file_extension=".p7s",
        is_double_extension=False,
        size_bytes=len(der_pkcs7),
        sha256_hash="a" * 64,
        raw_payload=der_pkcs7,
    )
    finding = AttachmentAnalyzer().analyze_single_attachment(att)
    assert finding.severity == "SAFE"


def test_p0_script_payload_claiming_pkcs7_signature_is_not_safe():
    """Arbitrary <script> payload claiming application/pkcs7-signature MUST NOT be SAFE."""
    att = AttachmentMetadata(
        filename="attachment_1.bin",
        original_filename="attachment_1.bin",
        content_type="application/pkcs7-signature",
        file_extension=".bin",
        is_double_extension=False,
        size_bytes=29,
        sha256_hash="b" * 64,
        raw_payload=b"<script>alert('xss')</script>",
    )
    finding = AttachmentAnalyzer().analyze_single_attachment(att)
    assert finding.severity != "SAFE"


def test_p0_executable_mz_claiming_pkcs7_signature_is_malicious():
    """PE executable (MZ) claiming application/pkcs7-signature MUST be MALICIOUS."""
    pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"
    att = AttachmentMetadata(
        filename="smime.p7s",
        original_filename="smime.p7s",
        content_type="application/pkcs7-signature",
        file_extension=".p7s",
        is_double_extension=False,
        size_bytes=len(pe_bytes),
        sha256_hash="c" * 64,
        raw_payload=pe_bytes,
    )
    finding = AttachmentAnalyzer().analyze_single_attachment(att)
    assert finding.severity == "MALICIOUS"


@pytest.mark.asyncio
async def test_p1_credential_solicitation_plus_identity_mismatch_escalates_to_malicious():
    """EVAL-081 pattern: Return-Path mismatch + credential solicitation escalates to MALICIOUS."""
    email = ParsedEmail(
        subject="Update Your Account",
        from_sender=EmailAddress(raw="support@ebay.com", address="support@ebay.com", domain="ebay.com"),
        return_path="bounce@mail.example.com",
        body_extracted_text="Please verify your account password and credit card details immediately.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    cnt_res = ContentSocialEngineeringAnalyzer().analyze_sync(email)
    score, tier, _, assessment = RiskEngine().evaluate(identity_result=id_res, content_result=cnt_res)
    assert tier.value == "MALICIOUS"
    assert score >= 75.0
    assert any("CORROBORATED-CREDENTIAL-PHISHING" in s for s in assessment["contributing_signals"])


@pytest.mark.asyncio
async def test_p1_legitimate_account_password_reset_is_clean():
    """Legitimate password-reset email from aligned domain without urgency coercion stays CLEAN."""
    email = ParsedEmail(
        subject="Your Password Reset Request",
        from_sender=EmailAddress(raw="noreply@company.com", address="noreply@company.com", domain="company.com"),
        return_path="noreply@company.com",
        body_extracted_text="You requested a password reset. Use the link in your portal if you initiated this.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    cnt_res = ContentSocialEngineeringAnalyzer().analyze_sync(email)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, content_result=cnt_res)
    assert tier.value == "CLEAN"
    assert score == 0.0


def test_p1_offline_reputation_provider_flags_known_malicious_domain():
    """OfflineReputationProvider flags configured malicious domains without network calls."""
    rep = OfflineReputationProvider(known_malicious_domains={"evil-phishing-kit.org"})
    analyzer = UrlAnalyzer(reputation_provider=rep)
    finding = analyzer.analyze_url("https://login.evil-phishing-kit.org/auth")
    assert finding is not None
    assert finding.severity == UrlRiskSeverity.MALICIOUS
    assert "REPUTATION_KNOWN_MALICIOUS" in (finding.reason or "")


def test_p2_failed_content_analyzer_cannot_silently_produce_clean():
    """Subsystem failure in ContentSocialEngineeringAnalyzer prevents silent CLEAN verdict."""
    score, tier, _, assessment = RiskEngine().evaluate(content_result={"analysis_status": "FAILED"})
    assert tier.value == "SUSPICIOUS"
    assert "ContentSocialEngineeringAnalyzer" in assessment["failed_modules"]
