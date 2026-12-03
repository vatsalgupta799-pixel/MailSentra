"""Comprehensive regression and verification test suite for JWT lifecycle,

session security, and Bearer token arbitration across MailSentra endpoints.
"""

from datetime import datetime, timedelta, timezone
import pytest
import pytest_asyncio
from jose import jwt
from sqlalchemy import select

from app.core.config import settings
from app.core.security import (
    JWT_AUDIENCE,
    JWT_ISSUER,
    create_access_token,
    decode_access_token,
    get_password_hash,
)
from app.models.user import User, UserRole


SAMPLE_EML = b"""From: alerts@internal.net
To: analyst@mailsentra.local
Subject: Telemetry Test Inbound
Message-ID: <auth_test_101@internal.net>
Date: Fri, 28 Nov 2026 12:00:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

This is a test RFC 5322 payload.
"""


@pytest_asyncio.fixture
async def analyst_user(db_session):
    """Provisions a valid, active SOC analyst in the test database."""
    stmt = select(User).where(User.email == "soc_analyst@mailsentra.com")
    res = await db_session.execute(stmt)
    user = res.scalar_one_or_none()
    if not user:
        user = User(
            email="soc_analyst@mailsentra.com",
            full_name="SOC Lead Analyst",
            hashed_password=get_password_hash("AnalystPass2026!"),
            role=UserRole.SOC_ANALYST,
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(user)
        await db_session.commit()
        await db_session.refresh(user)
    return user


@pytest_asyncio.fixture
async def inactive_user(db_session):
    """Provisions an inactive analyst account."""
    stmt = select(User).where(User.email == "inactive_analyst@mailsentra.com")
    res = await db_session.execute(stmt)
    user = res.scalar_one_or_none()
    if not user:
        user = User(
            email="inactive_analyst@mailsentra.com",
            full_name="Deactivated Analyst",
            hashed_password=get_password_hash("DeactivatedPass2026!"),
            role=UserRole.SOC_ANALYST,
            is_active=False,
            created_at=datetime.now(timezone.utc),
        )
        db_session.add(user)
        await db_session.commit()
        await db_session.refresh(user)
    return user


# ============================================================================
# 1. Valid JWT successfully accesses protected dashboard endpoints
# ============================================================================

@pytest.mark.asyncio
async def test_valid_jwt_accesses_dashboard_stats_and_scans(async_client, analyst_user, monkeypatch):
    """A valid, signed JWT for an active SOC analyst successfully reads /scans/stats and /scans."""
    monkeypatch.setattr(settings, "REQUIRE_INGESTION_AUTH", True)

    token = create_access_token(subject=analyst_user.email, role=analyst_user.role.value)
    headers = {"Authorization": f"Bearer {token}"}

    # 1. GET /api/v1/scans/stats
    res_stats = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert "total_scanned" in stats_data
    assert "clean_count" in stats_data
    assert "suspicious_count" in stats_data
    assert "malicious_count" in stats_data

    # 2. GET /api/v1/scans
    res_scans = await async_client.get("/api/v1/scans?limit=10", headers=headers)
    assert res_scans.status_code == 200
    assert isinstance(res_scans.json(), list)


# ============================================================================
# 2. Expired JWT receives HTTP 401 with RFC 6750 WWW-Authenticate header
# ============================================================================

@pytest.mark.asyncio
async def test_expired_jwt_receives_401(async_client, analyst_user):
    """An expired JWT is rejected with HTTP 401 and an explicit 'Token has expired' detail."""
    past_delta = timedelta(minutes=-15)
    expired_token = create_access_token(
        subject=analyst_user.email,
        role=analyst_user.role.value,
        expires_delta=past_delta,
    )
    headers = {"Authorization": f"Bearer {expired_token}"}

    # Test on stats endpoint
    res = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res.status_code == 401
    assert "expired" in res.json().get("detail", "").lower()
    www_auth = res.headers.get("www-authenticate", "")
    assert "Bearer" in www_auth
    assert "invalid_token" in www_auth


# ============================================================================
# 3. Invalid signature receives HTTP 401
# ============================================================================

@pytest.mark.asyncio
async def test_invalid_signature_receives_401(async_client, analyst_user):
    """A token signed with a foreign or forged secret key is rejected with HTTP 401."""
    foreign_secret = "completely_different_unauthorized_secret_key_32_bytes_long"
    now = datetime.now(timezone.utc)
    forged_token = jwt.encode(
        {
            "sub": analyst_user.email,
            "role": analyst_user.role.value,
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "iat": now,
            "exp": now + timedelta(minutes=60),
        },
        foreign_secret,
        algorithm=settings.ALGORITHM,
    )
    headers = {"Authorization": f"Bearer {forged_token}"}

    res = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res.status_code == 401
    assert "invalid bearer" in res.json().get("detail", "").lower()


# ============================================================================
# 4. Malformed JWT receives HTTP 401
# ============================================================================

@pytest.mark.asyncio
async def test_malformed_jwt_receives_401(async_client):
    """Malformed or non-decodable token strings receive HTTP 401."""
    malformed_tokens = [
        "not.a.valid.jwt",
        "randomgibberishstring",
        "eyJhbGciOiJIUzI1NiJ9.incomplete",
        "Bearer null",
    ]
    for bad_token in malformed_tokens:
        headers = {"Authorization": f"Bearer {bad_token}"}
        res = await async_client.get("/api/v1/scans/stats", headers=headers)
        assert res.status_code == 401
        assert "invalid bearer" in res.json().get("detail", "").lower() or "credentials" in res.json().get("detail", "").lower()


# ============================================================================
# 5. Missing token receives HTTP 401 under enforced auth
# ============================================================================

@pytest.mark.asyncio
async def test_missing_token_receives_401_when_auth_enforced(async_client, monkeypatch):
    """When REQUIRE_INGESTION_AUTH is enforced, unauthenticated telemetry requests receive HTTP 401."""
    monkeypatch.setattr(settings, "REQUIRE_INGESTION_AUTH", True)

    res_stats = await async_client.get("/api/v1/scans/stats")
    assert res_stats.status_code == 401
    assert "credentials required" in res_stats.json().get("detail", "").lower()

    res_scans = await async_client.get("/api/v1/scans")
    assert res_scans.status_code == 401


# ============================================================================
# 6. Changing the JWT secret invalidates previously signed tokens
# ============================================================================

@pytest.mark.asyncio
async def test_secret_rotation_invalidates_prior_tokens(async_client, analyst_user, monkeypatch):
    """Tokens signed with old secret are immediately invalidated when SECRET_KEY rotates."""
    # 1. Issue token under original secret
    original_token = create_access_token(subject=analyst_user.email, role=analyst_user.role.value)
    headers = {"Authorization": f"Bearer {original_token}"}

    # Verify it works
    res_before = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res_before.status_code == 200

    # 2. Rotate SECRET_KEY
    new_secret = "newly_rotated_production_secret_32_bytes_entropy_key"
    monkeypatch.setattr(settings, "SECRET_KEY", new_secret)

    # 3. Verify prior token is rejected with 401
    res_after = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res_after.status_code == 401
    assert "invalid bearer" in res_after.json().get("detail", "").lower()


# ============================================================================
# 7. Restarting backend with the same configured secret preserves valid tokens
# ============================================================================

@pytest.mark.asyncio
async def test_persistent_secret_preserves_token_across_sessions(async_client, analyst_user):
    """As long as the secret is unchanged, tokens remain valid across multiple request sessions."""
    token = create_access_token(subject=analyst_user.email, role=analyst_user.role.value)
    headers = {"Authorization": f"Bearer {token}"}

    # Simulate sequential sessions
    for _ in range(3):
        res = await async_client.get("/api/v1/scans/stats", headers=headers)
        assert res.status_code == 200
        assert res.json()["total_scanned"] >= 0


# ============================================================================
# 8. Deactivated or inactive accounts receive HTTP 401
# ============================================================================

@pytest.mark.asyncio
async def test_inactive_account_token_rejected_with_401(async_client, inactive_user):
    """A validly signed token for a deactivated user is rejected with HTTP 401."""
    token = create_access_token(subject=inactive_user.email, role=inactive_user.role.value)
    headers = {"Authorization": f"Bearer {token}"}

    res = await async_client.get("/api/v1/scans/stats", headers=headers)
    assert res.status_code == 401
    assert "inactive" in res.json().get("detail", "").lower()


# ============================================================================
# 9. Separation of Duties: Ingestion API Key cannot read scans (HTTP 403)
# ============================================================================

@pytest.mark.asyncio
async def test_ingestion_api_key_forbidden_from_reading_scans(async_client, monkeypatch):
    """Ingestion API keys are write-only credentials and MUST receive HTTP 403 on scan reads."""
    test_key = "ms_test_ingestion_api_key_entropy_256bits"
    monkeypatch.setattr(settings, "INGESTION_API_KEY", test_key)

    # 1. X-API-Key header
    res1 = await async_client.get("/api/v1/scans/stats", headers={"X-API-Key": test_key})
    assert res1.status_code == 403
    assert "write-only" in res1.json().get("detail", "").lower()

    # 2. Authorization: Bearer <api_key>
    res2 = await async_client.get("/api/v1/scans/stats", headers={"Authorization": f"Bearer {test_key}"})
    assert res2.status_code == 403

    # 3. Authorization: ApiKey <api_key>
    res3 = await async_client.get("/api/v1/scans", headers={"Authorization": f"ApiKey {test_key}"})
    assert res3.status_code == 403


# ============================================================================
# 10. Existing API-Key upload ingestion still works
# ============================================================================

@pytest.mark.asyncio
async def test_api_key_upload_still_works(async_client, monkeypatch):
    """Collectors using valid API keys can still successfully ingest emails."""
    test_key = "ms_valid_collector_api_key_256bits_entropy"
    monkeypatch.setattr(settings, "REQUIRE_INGESTION_AUTH", True)
    monkeypatch.setattr(settings, "INGESTION_API_KEY", test_key)

    files = {"file": ("ingestion_check.eml", SAMPLE_EML, "message/rfc822")}
    res = await async_client.post(
        "/api/v1/scans/upload",
        files=files,
        headers={"X-API-Key": test_key},
    )
    assert res.status_code == 201
    assert res.json()["status"] == "COMPLETED"
