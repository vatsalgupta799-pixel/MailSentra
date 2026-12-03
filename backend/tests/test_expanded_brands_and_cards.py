"""Regression tests for newly expanded ProtectedBrands and Steam/iTunes BEC gift-card patterns."""

import pytest

from app.models.scan import RiskTier
from app.modules.content_analysis.analyzer import ContentSocialEngineeringAnalyzer
from app.modules.contracts import RawEmailPayload
from app.modules.identity.analyzer import SenderIdentityAnalyzer
from app.modules.parser.parser import EmailParser
from app.modules.risk_engine.engine import RiskEngine


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "display_name,sender_email,expected_brand",
    [
        ("DHL Express Delivery", "notice@dhl-parcel-track.net", "DHL"),
        ("FedEx Shipping Alert", "alert@fedex-delivery-fee.org", "FedEx"),
        ("UPS Parcel Service", "tracking@ups-customs-pay.net", "UPS"),
        ("DocuSign Electronic Signature", "docs@docusign-envelope-view.com", "DocuSign"),
        ("Slack Security", "sso@slack-workspace-login.net", "Slack"),
        ("Adobe Sign", "sign@adobe-document-share.org", "Adobe"),
        ("Zoom Video", "invite@zoom-meeting-replay.net", "Zoom"),
        ("Stripe Billing", "payout@stripe-account-hold.com", "Stripe"),
        ("Coinbase Support", "verify@coinbase-wallet-alert.net", "Coinbase"),
    ],
)
async def test_expanded_brands_spoof_detected(display_name: str, sender_email: str, expected_brand: str):
    raw = (
        f'From: "{display_name}" <{sender_email}>\r\n'
        f"To: user@company.example\r\n"
        f"Subject: Notification\r\n\r\nPlease review.\r\n"
    ).encode()
    parsed = EmailParser().parse(RawEmailPayload(raw_bytes=raw, filename="brand.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    assert any(
        f.indicator == "DISPLAY_NAME_BRAND_IMPERSONATION" and expected_brand in (f.target_name or "")
        for f in id_res.findings
    ), f"Expected {expected_brand} impersonation finding, got {id_res.findings}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "display_name,sender_email",
    [
        ("DHL Express", "noreply@dhl.com"),
        ("FedEx", "tracking@fedex.com"),
        ("UPS", "pkginfo@ups.com"),
        ("DocuSign", "dse@docusign.net"),
        ("Slack", "feedback@slack.com"),
        ("Adobe", "mail@adobe.com"),
        ("Zoom", "no-reply@zoom.us"),
        ("Stripe", "support@stripe.com"),
        ("Coinbase", "no-reply@coinbase.com"),
    ],
)
async def test_expanded_brands_official_domains_clean(display_name: str, sender_email: str):
    raw = (
        f'From: "{display_name}" <{sender_email}>\r\n'
        f"To: user@company.example\r\n"
        f"Subject: Official Notice\r\n\r\nNormal notification.\r\n"
    ).encode()
    parsed = EmailParser().parse(RawEmailPayload(raw_bytes=raw, filename="legit_brand.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    assert not any(f.indicator == "DISPLAY_NAME_BRAND_IMPERSONATION" for f in id_res.findings)


@pytest.mark.parametrize(
    "subject,body,expect_suspicious",
    [
        (
            "Urgent Client Gift",
            "I am in a board meeting all day and cannot take calls. Please buy $500 in Steam cards before EOD and keep this confidential.",
            True,
        ),
        (
            "Quick Favor Needed",
            "As CEO I need you to purchase 5 iTunes cards by EOD. Do not call my office, handle discreetly.",
            True,
        ),
        (
            "Steam Digital Receipt",
            "Thank you for your purchase of Steam cards on your personal account. Order #ST-4491.",
            False,
        ),
    ],
)
def test_steam_and_itunes_bec_vs_receipt(subject: str, body: str, expect_suspicious: bool):
    raw = f"From: sender@example.com\r\nTo: user@example.com\r\nSubject: {subject}\r\n\r\n{body}\r\n".encode()
    parsed = EmailParser().parse(RawEmailPayload(raw_bytes=raw, filename="cards.eml"))
    cnt = ContentSocialEngineeringAnalyzer().analyze_sync(parsed)
    _, tier, _, _ = RiskEngine().evaluate(content_result=cnt)
    if expect_suspicious:
        assert cnt["is_suspicious"] is True
        assert tier == RiskTier.SUSPICIOUS
    else:
        assert cnt["is_suspicious"] is False
        assert tier == RiskTier.CLEAN
