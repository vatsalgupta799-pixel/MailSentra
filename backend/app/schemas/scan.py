"""Scan schemas for ingest, request, and status reporting."""

from datetime import datetime
from typing import Any, Dict, Optional
from pydantic import BaseModel, ConfigDict, Field
from app.models.scan import RiskTier, ScanStatus
from app.modules.contracts import ParsedEmail


class ScanCreateRequest(BaseModel):
    source: str = "direct_upload"
    metadata: Optional[Dict[str, Any]] = None


class RawEmailParseRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=15 * 1024 * 1024, description="RFC 5322 email string")
    filename: Optional[str] = Field(default="raw_email.eml", max_length=255)


class SMTPRelayIngestRequest(BaseModel):
    """Contract for authenticated upstream receiving-MTA ingestion."""

    raw_email_base64: str = Field(..., min_length=1, description="Base64-encoded RFC 5322 email bytes")
    filename: Optional[str] = Field(default="relay_message.eml", max_length=255)
    connecting_ip: str = Field(..., min_length=3, max_length=64)
    helo_domain: Optional[str] = Field(default=None, max_length=255)
    mail_from_envelope: Optional[str] = Field(default=None, max_length=320)
    is_trusted_mta: bool = Field(default=False)
    authenticated_connector_id: str = Field(..., min_length=1, max_length=128)
    mta_sanitization_guaranteed: bool = Field(default=False)
    relay_nonce: str = Field(..., min_length=8, max_length=128)
    relay_timestamp: int = Field(..., description="Unix epoch seconds when the MTA dispatched this payload")


class ScanResponse(BaseModel):
    id: int
    scan_uuid: str
    sender: Optional[str] = None
    recipient: Optional[str] = None
    subject: Optional[str] = None
    status: ScanStatus
    risk_score: float
    risk_tier: RiskTier
    verdict_summary: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanDetailResponse(ScanResponse):
    telemetry: Dict[str, Any]


class EmailParseResponse(BaseModel):
    scan_id: int
    scan_uuid: str
    status: ScanStatus
    parsed_email: ParsedEmail
    created_at: datetime


class DashboardStatsResponse(BaseModel):
    total_scanned: int = 0
    classified_count: int = 0
    pending_count: int = 0
    clean_count: int = 0
    suspicious_count: int = 0
    malicious_count: int = 0
    high_risk_findings_count: int = 0
    threat_detection_rate: float = 0.0
    active_alerts_count: int = 0
