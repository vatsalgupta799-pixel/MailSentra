"""Phase 3 security hardening, DB path stability, and dashboard reconciliation tests."""

import base64
import hashlib
import os
from pathlib import Path

import pytest
from app.core.config import Settings
from app.models.scan import RiskTier, ScanIncident, ScanStatus
from app.modules.attachment_analysis.analyzer import AttachmentAnalyzer
from app.modules.contracts import (
    AttachmentMetadata,
    AuthProtocolsResult,
    AuthResultsTrustProvenance,
    EmailAddress,
    EmailHeader,
    ParsedAuthResultItem,
    ParsedAuthResultsHeader,
    ParsedEmail,
    ProtocolStatus,
    RawEmailPayload,
)
from app.modules.identity.analyzer import SenderIdentityAnalyzer
from app.modules.parser.parser import EmailParser
from app.modules.risk_engine.engine import RiskEngine


# ---------------------------------------------------------------------------
# PHASE 1 (PROBE A): Fail-Closed Mailing-List Trust Regression Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_probe_a_1_single_forged_list_id_is_suspicious():
    raw = (
        b"From: Billing <billing@acme-corp.com>\r\n"
        b"Return-Path: <bounce@attacker-relay.com>\r\n"
        b"List-Id: <news.attacker-relay.com>\r\n"
        b"To: user@example.org\r\nSubject: Invoice\r\n\r\nPlease review."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p1.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"
    assert score >= 30.0
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


@pytest.mark.asyncio
async def test_probe_a_2_dual_forged_list_headers_without_auth_is_suspicious():
    raw = (
        b"From: Billing <billing@acme-corp.com>\r\n"
        b"Return-Path: <bounce@attacker-relay.com>\r\n"
        b"List-Id: <news.attacker-relay.com>\r\n"
        b"Precedence: list\r\n"
        b"To: user@example.org\r\nSubject: Invoice\r\n\r\nPlease review."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p2.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)
    assert not any(f.indicator == "MAILING_LIST_ENVELOPE_REWRITE" for f in id_res.findings)


@pytest.mark.asyncio
async def test_probe_a_3_forged_high_risk_tld_domain_is_suspicious():
    raw = (
        b"From: Billing <billing@acme-corp.com>\r\n"
        b"Return-Path: <bounce@attacker-relay.xyz>\r\n"
        b"List-Id: <news.attacker-relay.xyz>\r\n"
        b"Precedence: list\r\n"
        b"Authentication-Results: mx.example.org; dkim=pass header.d=attacker-relay.xyz\r\n"
        b"To: user@example.org\r\nSubject: Invoice\r\n\r\nPlease review."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p3.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    _, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"


@pytest.mark.asyncio
async def test_probe_a_4_forged_matching_return_path_nonbrand_without_auth_is_suspicious():
    raw = (
        b"From: Support <support@acme-corp.com>\r\n"
        b"Return-Path: <list-bounces@mail.evil-relay.org>\r\n"
        b"List-Id: <updates.evil-relay.org>\r\n"
        b"List-Unsubscribe: <mailto:unsub@evil-relay.org>\r\n"
        b"To: user@example.org\r\nSubject: Account Notice\r\n\r\nPlease review."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p4.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    _, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


@pytest.mark.asyncio
async def test_probe_a_5_legitimate_authenticated_mailing_list_is_clean():
    raw = (
        b"From: Alice <alice@example.org>\r\n"
        b"Return-Path: <python-list-bounces@python.org>\r\n"
        b"List-Id: <python-list.python.org>\r\n"
        b"List-Unsubscribe: <mailto:python-list-leave@python.org>\r\n"
        b"Precedence: list\r\n"
        b"Authentication-Results: mx.example.org; dkim=pass header.d=python.org; spf=pass smtp.mailfrom=python-list-bounces@python.org\r\n"
        b"To: python-list@python.org\r\nSubject: [Python] Release\r\n\r\nNotes."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p5.eml"))
    verified_auth = AuthProtocolsResult(
        dkim_status=ProtocolStatus.PASS,
        dkim_domain="python.org",
        spf_status=ProtocolStatus.PASS,
        spf_domain="python.org",
    )
    id_res = await SenderIdentityAnalyzer().analyze(parsed, auth_result=verified_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=verified_auth)
    assert tier.value == "CLEAN"
    assert score == 0.0
    assert any(f.indicator == "MAILING_LIST_ENVELOPE_REWRITE" for f in id_res.findings)


@pytest.mark.asyncio
async def test_forged_authres_and_arc_headers_in_uploaded_eml_cannot_bypass():
    """Attacker-injected Authentication-Results / ARC headers in raw EML MUST NOT grant mailing-list trust."""
    raw = (
        b"From: Billing <billing@acme-corp.com>\r\n"
        b"Return-Path: <bounce@attacker-relay.com>\r\n"
        b"List-Id: <news.attacker-relay.com>\r\n"
        b"Precedence: list\r\n"
        b"Authentication-Results: mx.attacker-relay.com; dkim=pass header.d=attacker-relay.com; spf=pass smtp.mailfrom=bounce@attacker-relay.com\r\n"
        b"ARC-Authentication-Results: i=1; mx.attacker-relay.com; dkim=pass header.d=attacker-relay.com\r\n"
        b"To: user@example.org\r\nSubject: Invoice\r\n\r\nPlease review."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="forged_authres.eml"))
    # Even if an untrusted ParsedAuthResultsHeader is present (is_trusted=False / mismatched authserv_id),
    # mailing-list trust MUST remain denied.
    untrusted_auth = AuthProtocolsResult(
        parsed_auth_results=[
            ParsedAuthResultsHeader(
                authserv_id="mx.attacker-relay.com",
                provenance=AuthResultsTrustProvenance.UNTRUSTED_SENDER,
                is_trusted=False,
                raw_header="mx.attacker-relay.com; dkim=pass header.d=attacker-relay.com",
                results=[
                    ParsedAuthResultItem(
                        method="dkim",
                        status=ProtocolStatus.PASS,
                        properties={"header.d": "attacker-relay.com"},
                    )
                ],
            )
        ]
    )
    id_res = await SenderIdentityAnalyzer().analyze(parsed, auth_result=untrusted_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=untrusted_auth)
    assert tier.value == "SUSPICIOUS"
    assert score >= 30.0
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)
    assert not any(f.indicator == "MAILING_LIST_ENVELOPE_REWRITE" for f in id_res.findings)


@pytest.mark.asyncio
async def test_trusted_upstream_mta_authres_allows_aligned_mailing_list():
    """Trusted upstream MTA Authentication-Results (is_trusted=True) aligned with list domain is honored."""
    raw = (
        b"From: Alice <alice@example.org>\r\n"
        b"Return-Path: <list-bounces@lists.trusted-org.org>\r\n"
        b"List-Id: <dev.lists.trusted-org.org>\r\n"
        b"List-Unsubscribe: <mailto:leave@lists.trusted-org.org>\r\n"
        b"To: dev@lists.trusted-org.org\r\nSubject: Weekly Notes\r\n\r\nNotes."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="trusted_list.eml"))
    trusted_auth = AuthProtocolsResult(
        parsed_auth_results=[
            ParsedAuthResultsHeader(
                authserv_id="mx.internal.corp",
                provenance=AuthResultsTrustProvenance.TRUSTED_UPSTREAM,
                authserv_id_matched_config=True,
                authenticated_connector_id="relay-01",
                mta_sanitization_guaranteed=True,
                is_trusted=True,
                raw_header="mx.internal.corp; dkim=pass header.d=lists.trusted-org.org",
                results=[
                    ParsedAuthResultItem(
                        method="dkim",
                        status=ProtocolStatus.PASS,
                        properties={"header.d": "lists.trusted-org.org"},
                    )
                ],
            )
        ]
    )
    id_res = await SenderIdentityAnalyzer().analyze(parsed, auth_result=trusted_auth)
    score, tier, _, _ = RiskEngine().evaluate(identity_result=id_res, auth_result=trusted_auth)
    assert tier.value == "CLEAN"
    assert score == 0.0
    assert any(f.indicator == "MAILING_LIST_ENVELOPE_REWRITE" for f in id_res.findings)


@pytest.mark.asyncio
async def test_probe_a_6_protected_brand_with_list_headers_is_suspicious():
    raw = (
        b"From: PayPal Security <security@paypal.com>\r\n"
        b"Return-Path: <bounce@attacker-relay.com>\r\n"
        b"List-Id: <alerts.attacker-relay.com>\r\n"
        b"Precedence: list\r\n"
        b"Authentication-Results: mx.example.org; dkim=pass header.d=attacker-relay.com\r\n"
        b"To: victim@example.org\r\nSubject: PayPal Security Alert\r\n\r\nVerify now."
    )
    parsed = await EmailParser().analyze(RawEmailPayload(raw_bytes=raw, filename="p6.eml"))
    id_res = await SenderIdentityAnalyzer().analyze(parsed)
    _, tier, _, _ = RiskEngine().evaluate(identity_result=id_res)
    assert tier.value == "SUSPICIOUS"
    assert any(f.indicator == "FROM_RETURN_PATH_MISMATCH" for f in id_res.findings)


# ---------------------------------------------------------------------------
# PHASE 2 (PROBE B): PKCS#7 Attachment Validation Regression Tests
# ---------------------------------------------------------------------------

def _make_p7s_email(raw_bytes: bytes) -> ParsedEmail:
    return ParsedEmail(
        subject="SMIME Test",
        from_sender=EmailAddress(raw="a@example.org", address="a@example.org", domain="example.org"),
        attachments=[
            AttachmentMetadata(
                filename="smime.p7s",
                original_filename="smime.p7s",
                file_extension="p7s",
                sha256_hash=hashlib.sha256(raw_bytes).hexdigest(),
                content_type="application/pkcs7-signature",
                size_bytes=len(raw_bytes),
                content_disposition="attachment",
                raw_payload=raw_bytes,
            )
        ],
    )


@pytest.mark.asyncio
async def test_probe_b_valid_der_and_pem_pkcs7_are_safe():
    valid_der = b"\x30\x16\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\x00" * 11
    pem_bytes = b"-----BEGIN PKCS7-----\n" + base64.b64encode(valid_der) + b"\n-----END PKCS7-----\n"

    for payload in (valid_der, pem_bytes):
        res = await AttachmentAnalyzer().analyze(_make_p7s_email(payload))
        score, tier, _, _ = RiskEngine().evaluate(attachment_result=res)
        assert res.findings[0].severity == "SAFE"
        assert tier.value == "CLEAN"
        assert score == 0.0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "malformed_bytes,expected_att_sev",
    [
        (b"\x30\x16\x06\x09\x2a\x86\x48\x86", "SUSPICIOUS"),  # truncated DER
        (b"\x30\x82\xff\xff\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02", "SUSPICIOUS"),  # invalid ASN.1 length
        (b"\x30\x16\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" + b"\x00" * 11, "SUSPICIOUS"),  # wrong OID
        (b"RANDOM_ARBITRARY_BYTES_NOT_ASN1_123456", "SUSPICIOUS"),  # arbitrary bytes
        (b"<script>alert(1)</script>", "MALICIOUS"),  # script-like content
        (b"", "SUSPICIOUS"),  # empty
        (b"X" * 102400, "SUSPICIOUS"),  # oversized malformed
    ],
)
async def test_probe_b_malformed_pkcs7_never_classified_safe(malformed_bytes: bytes, expected_att_sev: str):
    res = await AttachmentAnalyzer().analyze(_make_p7s_email(malformed_bytes))
    score, tier, _, _ = RiskEngine().evaluate(attachment_result=res)
    assert res.findings[0].severity == expected_att_sev
    assert res.findings[0].severity != "SAFE"
    assert tier.value in {"SUSPICIOUS", "MALICIOUS"}
    assert score >= 30.0


# ---------------------------------------------------------------------------
# PHASE 3: Deterministic Database Path Tests
# ---------------------------------------------------------------------------

def test_database_url_is_independent_of_working_directory():
    expected_db = (Path(__file__).resolve().parents[1] / "mailsentra.db").as_posix()
    expected_url = f"sqlite+aiosqlite:///{expected_db}"
    orig_cwd = os.getcwd()
    try:
        os.chdir(Path(__file__).resolve().parents[2])  # repo root
        s_root = Settings()
        os.chdir(Path(__file__).resolve().parents[1])  # backend/
        s_backend = Settings()
    finally:
        os.chdir(orig_cwd)

    assert s_root.DATABASE_URL == expected_url
    assert s_backend.DATABASE_URL == expected_url
    assert s_root.DATABASE_URL == s_backend.DATABASE_URL


def test_database_url_explicit_override_preserved():
    pg_url = "postgresql+asyncpg://user:pass@localhost:5432/mailsentra"
    s = Settings(DATABASE_URL=pg_url)
    assert s.DATABASE_URL == pg_url


# ---------------------------------------------------------------------------
# PHASE 4: Dashboard Stats Mixed PENDING / Classified Reconciliation Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_dashboard_stats_reconciles_pending_and_classified_scans(async_client, db_session):
    s_clean = ScanIncident(
        scan_uuid="p3-clean-1",
        sender="a@example.org",
        recipient="b@example.org",
        subject="Clean",
        status=ScanStatus.COMPLETED,
        risk_score=0.0,
        risk_tier=RiskTier.CLEAN,
        telemetry={},
    )
    s_susp = ScanIncident(
        scan_uuid="p3-susp-1",
        sender="c@example.org",
        recipient="b@example.org",
        subject="Suspicious",
        status=ScanStatus.COMPLETED,
        risk_score=55.0,
        risk_tier=RiskTier.SUSPICIOUS,
        telemetry={},
    )
    s_pend = ScanIncident(
        scan_uuid="p3-pend-1",
        sender="legacy@example.org",
        recipient="b@example.org",
        subject="Legacy Unclassified",
        status=ScanStatus.COMPLETED,
        risk_score=0.0,
        risk_tier=RiskTier.PENDING,
        telemetry={},
    )
    db_session.add_all([s_clean, s_susp, s_pend])
    await db_session.commit()

    res = await async_client.get("/api/v1/scans/stats")
    assert res.status_code == 200
    data = res.json()
    assert data["total_scanned"] >= 3
    assert data["pending_count"] >= 1
    assert data["classified_count"] == data["clean_count"] + data["suspicious_count"] + data["malicious_count"]
    assert data["total_scanned"] == data["classified_count"] + data["pending_count"]
    # Unclassified PENDING must not dilute detection rate as CLEAN
    expected_rate = round(((data["suspicious_count"] + data["malicious_count"]) / data["classified_count"]) * 100.0, 1)
    assert data["threat_detection_rate"] == expected_rate
