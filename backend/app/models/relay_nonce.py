"""Persistent SMTP relay nonce model for atomic cross-worker replay protection."""

from datetime import datetime, timezone
from sqlalchemy import DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.db.base import Base


class RelayNonce(Base):
    """Stores consumed receiving-MTA relay nonces to prevent replay across workers."""

    __tablename__ = "relay_nonces"
    __table_args__ = (
        UniqueConstraint("connector_id", "nonce", name="uq_relay_connector_nonce"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    connector_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
