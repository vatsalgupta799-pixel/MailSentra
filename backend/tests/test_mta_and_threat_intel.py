"""Tests for server-controlled receiving-MTA trust, DB replay protection, SSRF DNS checks, and CircuitBreaker."""

import base64
import socket
import time
import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.modules.url_analysis.reputation import (
    CircuitBreaker,
    ThreatIntelFeedConfig,
    ThreatIntelFeedManager,
    validate_feed_url,
)
from main import app


def test_validate_feed_url_ssrf_and_dns_resolution(monkeypatch):
    assert validate_feed_url("https://openphish.com/feed.txt")[0] is True
    assert validate_feed_url("https://urlhaus-api.abuse.ch/v1/urls/recent/")[0] is True
    assert validate_feed_url("http://openphish.com/feed.txt")[0] is False
    assert validate_feed_url("https://127.0.0.1/feed.txt")[0] is False
    assert validate_feed_url("https://[::1]/feed.txt")[0] is False
    assert validate_feed_url("https://169.254.169.254/latest/meta-data/")[0] is False
    assert validate_feed_url("https://10.0.0.5/internal")[0] is False
    assert validate_feed_url("https://localhost/feed")[0] is False
    assert validate_feed_url("https://evil-unapproved-feed.example/list.txt")[0] is False

    # Simulate DNS rebinding / private IPv4/IPv6 resolution for an allowlisted hostname
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.12", 443))],
    )
    ok_priv4, msg_priv4 = validate_feed_url("https://openphish.com/feed.txt", resolve_dns=True)
    assert ok_priv4 is False and "forbidden IP" in msg_priv4

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 443, 0, 0))],
    )
    ok_priv6, _ = validate_feed_url("https://openphish.com/feed.txt", resolve_dns=True)
    assert ok_priv6 is False

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    assert validate_feed_url("https://openphish.com/feed.txt", resolve_dns=True)[0] is True


def test_threat_intel_manager_caching_and_circuit_breaker_recovery():
    cfg = ThreatIntelFeedConfig(
        provider_name="openphish",
        feed_url="https://openphish.com/feed.txt",
        enabled=True,
    )
    mgr = ThreatIntelFeedManager(feeds=[cfg])
    mgr.breakers["openphish"] = CircuitBreaker(failure_threshold=3, recovery_seconds=0)
    assert mgr.lookup_domain("unknown-example.org").status == "UNKNOWN"

    added = mgr.ingest_feed_entries("openphish", {"evil-phish.example", "bad.evil-phish.example"}, ttl_seconds=60)
    assert added == 2
    verdict = mgr.lookup_domain("evil-phish.example")
    assert verdict.status == "KNOWN_MALICIOUS"
    assert verdict.source == "threat_intel:openphish"

    for _ in range(3):
        mgr.record_sync_failure("openphish", "timeout")
    assert mgr.breakers["openphish"].allow_request() is True  # recovery_seconds=0 -> half-open allowed
    mgr.ingest_feed_entries("openphish", {"evil-phish.example"}, ttl_seconds=60)
    assert mgr.health["openphish"].status == "HEALTHY"
    assert mgr.breakers["openphish"].is_open is False


@pytest.mark.asyncio
async def test_smtp_relay_server_trust_and_persistent_replay(monkeypatch):
    monkeypatch.setattr(settings, "REQUIRE_INGESTION_AUTH", False)
    raw_b64 = base64.b64encode(
        b"From: sender@example.com\r\nTo: user@example.com\r\nSubject: Relay Test\r\n\r\nHello\r\n"
    ).decode()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Disabled when LOCAL_AUTHSERV_ID is unconfigured
        monkeypatch.setattr(settings, "LOCAL_AUTHSERV_ID", None)
        r_unconf = await client.post(
            f"{settings.API_V1_STR}/scans/smtp-relay",
            json={
                "raw_email_base64": raw_b64,
                "connecting_ip": "198.51.100.10",
                "is_trusted_mta": True,
                "authenticated_connector_id": "mta-edge-01",
                "relay_nonce": "nonce-12345678",
                "relay_timestamp": int(time.time()),
            },
        )
        assert r_unconf.status_code == 503

        # Configure LOCAL_AUTHSERV_ID + server-side allowlisted connector
        monkeypatch.setattr(settings, "LOCAL_AUTHSERV_ID", "mx.example.com")
        monkeypatch.setattr(settings, "TRUSTED_MTA_CONNECTORS", "mta-edge-01")

        # 2. Forged client is_trusted_mta=True with unapproved connector MUST be rejected (403)
        r_forged = await client.post(
            f"{settings.API_V1_STR}/scans/smtp-relay",
            json={
                "raw_email_base64": raw_b64,
                "connecting_ip": "198.51.100.10",
                "is_trusted_mta": True,
                "authenticated_connector_id": "rogue-connector",
                "relay_nonce": "nonce-rogue-1234",
                "relay_timestamp": int(time.time()),
            },
        )
        assert r_forged.status_code == 403

        # 3. Stale & future timestamps rejected (401)
        for delta in (-301, 301):
            r_ts = await client.post(
                f"{settings.API_V1_STR}/scans/smtp-relay",
                json={
                    "raw_email_base64": raw_b64,
                    "connecting_ip": "198.51.100.10",
                    "is_trusted_mta": False,
                    "authenticated_connector_id": "mta-edge-01",
                    "relay_nonce": f"nonce-ts-{delta}-{time.time_ns()}",
                    "relay_timestamp": int(time.time()) + delta,
                },
            )
            assert r_ts.status_code == 401

        # 4. Authorized connector accepted (even if client leaves is_trusted_mta=False), replay rejected (409)
        valid_payload = {
            "raw_email_base64": raw_b64,
            "connecting_ip": "198.51.100.10",
            "helo_domain": "mail.example.com",
            "mail_from_envelope": "sender@example.com",
            "is_trusted_mta": False,
            "authenticated_connector_id": "mta-edge-01",
            "mta_sanitization_guaranteed": True,
            "relay_nonce": f"nonce-valid-{time.time_ns()}",
            "relay_timestamp": int(time.time()),
        }
        r_ok = await client.post(f"{settings.API_V1_STR}/scans/smtp-relay", json=valid_payload)
        assert r_ok.status_code == 201
        r_replay = await client.post(f"{settings.API_V1_STR}/scans/smtp-relay", json=valid_payload)
        assert r_replay.status_code == 409


@pytest.mark.asyncio
async def test_smtp_relay_invalid_api_key_and_concurrent_replay(monkeypatch):
    import asyncio
    monkeypatch.setattr(settings, "REQUIRE_INGESTION_AUTH", True)
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "ms_live_valid_test_key_9876543210")
    monkeypatch.setattr(settings, "LOCAL_AUTHSERV_ID", "mx.example.com")
    monkeypatch.setattr(settings, "TRUSTED_MTA_CONNECTORS", "mta-edge-01")
    raw_b64 = base64.b64encode(
        b"From: sender@example.com\r\nTo: user@example.com\r\nSubject: Concurrent Relay\r\n\r\nHi\r\n"
    ).decode()
    payload = {
        "raw_email_base64": raw_b64,
        "connecting_ip": "198.51.100.10",
        "is_trusted_mta": False,
        "authenticated_connector_id": "mta-edge-01",
        "relay_nonce": f"nonce-conc-{time.time_ns()}",
        "relay_timestamp": int(time.time()),
    }
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Invalid API key rejected
        r_bad_key = await client.post(
            f"{settings.API_V1_STR}/scans/smtp-relay",
            headers={"X-API-Key": "wrong_key"},
            json=payload,
        )
        assert r_bad_key.status_code in (401, 403)

        # Concurrent duplicate nonce requests: exactly 1 succeeds (201), 1 fails replay (409)
        r1, r2 = await asyncio.gather(
            client.post(
                f"{settings.API_V1_STR}/scans/smtp-relay",
                headers={"X-API-Key": "ms_live_valid_test_key_9876543210"},
                json=payload,
            ),
            client.post(
                f"{settings.API_V1_STR}/scans/smtp-relay",
                headers={"X-API-Key": "ms_live_valid_test_key_9876543210"},
                json=payload,
            ),
        )
        assert sorted([r1.status_code, r2.status_code]) == [201, 409]


@pytest.mark.asyncio
async def test_fetch_and_sync_feed_ssrf_redirect_size_and_timeout(monkeypatch):
    import httpx

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    cfg = ThreatIntelFeedConfig(
        provider_name="openphish",
        feed_url="https://openphish.com/feed.txt",
        enabled=True,
        max_response_bytes=100,
    )
    mgr = ThreatIntelFeedManager(feeds=[cfg])

    # 1. Valid mocked feed sync
    ok_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="https://phish1.example/login\nhttps://phish2.example/auth\n"))
    )
    count = await mgr.fetch_and_sync_feed("openphish", http_client=ok_client)
    await ok_client.aclose()
    assert count == 2
    assert mgr.lookup_domain("phish1.example").status == "KNOWN_MALICIOUS"

    # 2. 3xx redirect SSRF blocked
    redir_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "http://169.254.169.254/"}))
    )
    with pytest.raises(ValueError, match="Redirect-based SSRF"):
        await mgr.fetch_and_sync_feed("openphish", http_client=redir_client)
    await redir_client.aclose()

    # 3. Oversized response blocked
    big_client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="a" * 250))
    )
    with pytest.raises(ValueError, match="max_response_bytes"):
        await mgr.fetch_and_sync_feed("openphish", http_client=big_client)
    await big_client.aclose()

    # 4. Third failure (DNS rebinding at connection time) trips CircuitBreaker
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(ValueError, match="forbidden IP"):
        await mgr.fetch_and_sync_feed("openphish")
    assert mgr.health["openphish"].status == "CIRCUIT_OPEN"
    assert mgr.breakers["openphish"].is_open is True
