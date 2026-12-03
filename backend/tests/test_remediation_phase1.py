"""Focused regression tests for MailSentra Detection Remediation Phase 1."""

import pytest
from app.modules.attachment_analysis.analyzer import AttachmentAnalyzer
from app.modules.content_analysis.analyzer import ContentSocialEngineeringAnalyzer
from app.modules.contracts import (
    AttachmentMetadata,
    AuthProtocolsResult,
    EmailAddress,
    EmailHeader,
    ParsedEmail,
    ProtocolStatus,
    UrlAnalysisResult,
    UrlFinding,
    UrlRiskSeverity,
)
from app.modules.identity.analyzer import SenderIdentityAnalyzer
from app.modules.risk_engine.engine import RiskEngine


@pytest.mark.asyncio
async def test_1_legitimate_mailing_list_email_is_clean():
    """Legitimate mailing-list VERP/Sender/Reply-To rewrites with List-Id headers do not trigger false positives."""
    email = ParsedEmail(
        subject="[exmh-workers] Patch review",
        from_sender=EmailAddress(raw="alice@munnari.oz.au", address="alice@munnari.oz.au", domain="munnari.oz.au"),
        return_path="exmh-workers-admin@spamassassin.taint.org",
        sender=EmailAddress(raw="exmh-workers-admin@spamassassin.taint.org", address="exmh-workers-admin@spamassassin.taint.org", domain="spamassassin.taint.org"),
        reply_to=EmailAddress(raw="exmh-workers@spamassassin.taint.org", address="exmh-workers@spamassassin.taint.org", domain="spamassassin.taint.org"),
        headers=[
            EmailHeader(name="List-Id", value="<exmh-workers.spamassassin.taint.org>"),
            EmailHeader(name="List-Unsubscribe", value="<https://spamassassin.taint.org/mailman/listinfo/exmh-workers>"),
            EmailHeader(name="Precedence", value="list"),
            EmailHeader(
                name="Authentication-Results",
                value="mx.example.org; dkim=pass header.d=spamassassin.taint.org; spf=pass smtp.mailfrom=exmh-workers-admin@spamassassin.taint.org",
            ),
        ],
        body_extracted_text="Here is the patch for the Tcl/Tk handler.",
    )
    verified_auth = AuthProtocolsResult(
        dkim_status=ProtocolStatus.PASS,
        dkim_domain="spamassassin.taint.org",
        spf_status=ProtocolStatus.PASS,
        spf_domain="spamassassin.taint.org",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, auth_result=verified_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=verified_auth)
    assert tier.value == "CLEAN"
    assert score == 0.0
    assert any(f.indicator == "MAILING_LIST_ENVELOPE_REWRITE" for f in id_res.findings)


@pytest.mark.asyncio
async def test_2_malicious_email_disguised_as_mailing_list_still_caught():
    """Spoofing List-Id headers does NOT exempt an email with brand impersonation or foreign Return-Path."""
    email = ParsedEmail(
        subject="PayPal Account Suspended",
        from_sender=EmailAddress(
            raw='"PayPal Security" <alert@evil-phish.org>',
            display_name="PayPal Security",
            address="alert@evil-phish.org",
            domain="evil-phish.org",
        ),
        return_path="bounce@unrelated-attacker.ru",
        headers=[EmailHeader(name="List-Id", value="<updates.legit-list.org>")],
        body_extracted_text="Verify your password immediately.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    url_res = UrlAnalysisResult(
        analysis_status="COMPLETED",
        total_urls_scanned=1,
        highest_severity=UrlRiskSeverity.MALICIOUS,
        findings=[UrlFinding(url="http://signin.paypal.com.evil-phish.org/login", defanged_url="hxxp://signin.paypal.com.evil-phish.org/login", severity=UrlRiskSeverity.MALICIOUS, reason="[SUBDOMAIN_BRAND_IMPERSONATION]")],
    )
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, url_result=url_res)
    assert tier.value == "MALICIOUS"
    assert score >= 75.0


@pytest.mark.asyncio
async def test_3_genuine_sender_identity_mismatch_still_flagged():
    """Without mailing-list headers, Return-Path/Reply-To mismatches remain flagged as SUSPICIOUS."""
    email = ParsedEmail(
        subject="Invoice #9921",
        from_sender=EmailAddress(raw="billing@vendor.com", address="billing@vendor.com", domain="vendor.com"),
        return_path="bounce@suspicious-relay.net",
        reply_to=EmailAddress(raw="collect@other-domain.org", address="collect@other-domain.org", domain="other-domain.org"),
        body_extracted_text="Please review the attached invoice.",
    )
    verified_auth = AuthProtocolsResult(
        dkim_status=ProtocolStatus.PASS,
        dkim_domain="spamassassin.taint.org",
        spf_status=ProtocolStatus.PASS,
        spf_domain="spamassassin.taint.org",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, auth_result=verified_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=verified_auth)
    assert tier.value == "SUSPICIOUS"
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


def test_4_legitimate_pgp_signature_with_fallback_bin_is_safe():
    """An ASCII-armored PGP signature with parser fallback attachment_1.bin must be SAFE."""
    pgp_bytes = b"-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v1.0.6\niD8DBQE9a1b2c3d4\n-----END PGP SIGNATURE-----\n"
    att = AttachmentMetadata(
        filename="attachment_1.bin",
        original_filename="attachment_1.bin",
        content_type="application/pgp-signature",
        file_extension=".bin",
        is_double_extension=False,
        size_bytes=len(pgp_bytes),
        sha256_hash="a" * 64,
        raw_payload=pgp_bytes,
    )
    finding = AttachmentAnalyzer().analyze_single_attachment(att)
    assert finding.severity == "SAFE"
    assert finding.is_executable_or_script is False


def test_5_dangerous_executable_disguised_as_pgp_signature_is_malicious():
    """A PE executable (MZ header) claiming application/pgp-signature MUST still be MALICIOUS."""
    pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"
    att = AttachmentMetadata(
        filename="attachment_1.bin",
        original_filename="attachment_1.bin",
        content_type="application/pgp-signature",
        file_extension=".bin",
        is_double_extension=False,
        size_bytes=len(pe_bytes),
        sha256_hash="b" * 64,
        raw_payload=pe_bytes,
    )
    finding = AttachmentAnalyzer().analyze_single_attachment(att)
    assert finding.severity == "MALICIOUS"
    assert finding.is_executable_or_script is True


def test_6_suspicious_text_only_social_engineering_email():
    """Corroborated credential + urgency coercion in text-only email triggers SUSPICIOUS (not MALICIOUS)."""
    email = ParsedEmail(
        subject="Final Warning: Account Suspended",
        body_extracted_text="Your account has been suspended. Act now within 24 hours to verify your password and PIN.",
    )
    cnt_res = ContentSocialEngineeringAnalyzer().analyze_sync(email)
    assert cnt_res["is_suspicious"] is True
    score, tier, _, _ = RiskEngine().evaluate(content_result=cnt_res)
    assert tier.value == "SUSPICIOUS"
    assert 30.0 <= score < 75.0


def test_7_ordinary_marketing_email_is_not_flagged():
    """Ordinary newsletter/marketing email without coercion/financial scam patterns remains CLEAN."""
    email = ParsedEmail(
        subject="Monthly Product Newsletter — October Edition",
        from_sender=EmailAddress(raw="news@company.com", address="news@company.com", domain="company.com"),
        return_path="news@company.com",
        body_extracted_text="Welcome to our October product update! Check out our new documentation and community highlights.",
    )
    cnt_res = ContentSocialEngineeringAnalyzer().analyze_sync(email)
    assert cnt_res["is_suspicious"] is False
    score, tier, _, _ = RiskEngine().evaluate(content_result=cnt_res)
    assert tier.value == "CLEAN"
    assert score == 0.0


@pytest.mark.asyncio
async def test_8_and_9_corroborated_url_and_identity_spoofing_elevates_to_malicious():
    """Suspicious brand-spoofing URL corroborated by Return-Path mismatch elevates to MALICIOUS."""
    email = ParsedEmail(
        subject="Security Update",
        from_sender=EmailAddress(raw="support@paypal.com", address="support@paypal.com", domain="paypal.com"),
        return_path="bounce@attacker.example",
        body_extracted_text="Sign in to resolve your account.",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email)
    url_res = UrlAnalysisResult(
        analysis_status="COMPLETED",
        total_urls_scanned=1,
        highest_severity=UrlRiskSeverity.SUSPICIOUS,
        findings=[
            UrlFinding(
                url="http://paypal.com.login-user1616.info/webscr.php?cmd=LogIn",
                defanged_url="hxxp://paypal.com.login-user1616.info/webscr.php?cmd=LogIn",
                severity=UrlRiskSeverity.SUSPICIOUS,
                reason="[SUBDOMAIN_BRAND_IMPERSONATION] Subdomain contains embedded brand domain 'paypal.com'",
            )
        ],
    )
    score, tier, _, assessment = RiskEngine().evaluate(identity_result=id_res, url_result=url_res)
    assert tier.value == "MALICIOUS"
    assert score >= 75.0
    assert any("CORROBORATED-PHISHING" in s for s in assessment["contributing_signals"])


@pytest.mark.asyncio
async def test_10_organizational_identity_mismatch_preserved():
    """Organizational identity mismatch detection remains intact after remediation."""
    email = ParsedEmail(
        subject="Official Notice: Summer Academic Internship",
        from_sender=EmailAddress(raw="sender@external-uni.in", address="sender@external-uni.in", domain="external-uni.in"),
        to_recipients=[EmailAddress(raw="student@stu.upes.ac.in", address="student@stu.upes.ac.in", domain="stu.upes.ac.in")],
        body_extracted_text="Official notice for students of UPES regarding academic internship.",
    )
    verified_auth = AuthProtocolsResult(
        dkim_status=ProtocolStatus.PASS,
        dkim_domain="spamassassin.taint.org",
        spf_status=ProtocolStatus.PASS,
        spf_domain="spamassassin.taint.org",
    )
    id_res = await SenderIdentityAnalyzer().analyze(email, auth_result=verified_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=verified_auth)
    assert tier.value == "SUSPICIOUS"
    assert any(f.indicator == "ORGANIZATIONAL_IDENTITY_MISMATCH" for f in id_res.findings)
