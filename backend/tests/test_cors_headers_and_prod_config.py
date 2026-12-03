"""Tests for CORS allowlists, security headers, and production startup configuration checks."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from main import app, lifespan


@pytest.mark.asyncio
async def test_cors_allows_configured_origin_and_blocks_unapproved():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Allowed origin preflight
        ok_pre = await client.options(
            f"{settings.API_V1_STR}/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, Content-Type",
            },
        )
        assert ok_pre.status_code == 200
        assert ok_pre.headers.get("access-control-allow-origin") == "http://localhost:5173"
        allowed_methods = ok_pre.headers.get("access-control-allow-methods", "")
        assert "*" not in allowed_methods
        assert "GET" in allowed_methods

        # Unapproved origin preflight
        bad_origin = await client.options(
            f"{settings.API_V1_STR}/health",
            headers={
                "Origin": "https://evil.attacker.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert "access-control-allow-origin" not in bad_origin.headers

        # Disallowed HTTP method preflight
        bad_method = await client.options(
            f"{settings.API_V1_STR}/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "TRACE",
            },
        )
        assert bad_method.status_code == 400

        # Disallowed header preflight
        bad_header = await client.options(
            f"{settings.API_V1_STR}/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "X-Evil-Header",
            },
        )
        assert bad_header.status_code == 400


@pytest.mark.asyncio
async def test_security_headers_and_api_cache_control():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        resp = await client.get(f"{settings.API_V1_STR}/auth/me")
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in (resp.headers.get("content-security-policy") or "")
        assert resp.headers.get("cache-control") == "no-store"


@pytest.mark.asyncio
async def test_production_rejects_wildcard_cors(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "SECRET_KEY", "A_Strong_Random_Production_Secret_Key_Over_32_Chars_Long!")
    monkeypatch.setattr(settings, "INGESTION_API_KEY", "ms_live_strong_test_key_1234567890")
    monkeypatch.setattr(settings, "ALLOWED_ORIGINS", "*")
    monkeypatch.setattr(settings, "INITIAL_ADMIN_PASSWORD", None)

    with pytest.raises(RuntimeError, match="Wildcard '\\*' is forbidden"):
        async with lifespan(app):
            pass
