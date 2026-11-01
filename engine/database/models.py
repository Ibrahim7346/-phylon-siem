from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from engine.database.base import Base
from engine.database.types import UTCDateTime


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DetectionRecord(Base):
    """Persistent database representation of a PHYLON detection."""

    __tablename__ = "detections"

    detection_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
    )

    rule_id: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    severity: Mapped[str] = mapped_column(String(20), nullable=False)

    source_host: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    username: Mapped[str | None] = mapped_column(String(255))
    process_name: Mapped[str | None] = mapped_column(String(255))

    event_category: Mapped[str | None] = mapped_column(String(100))
    event_action: Mapped[str | None] = mapped_column(String(100))

    first_seen: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )
    last_seen: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )

    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    event_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    incident_links: Mapped[list["IncidentDetection"]] = relationship(
        back_populates="detection",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        CheckConstraint("event_count >= 1", name="ck_detection_event_count"),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_detection_severity",
        ),
        CheckConstraint(
            "last_seen >= first_seen",
            name="ck_detection_timestamp_order",
        ),
        Index("ix_detections_rule_id", "rule_id"),
        Index("ix_detections_severity", "severity"),
        Index("ix_detections_first_seen", "first_seen"),
        Index("ix_detections_source_host", "source_host"),
    )


class IncidentRecord(Base):
    """Persistent database representation of a PHYLON incident."""

    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
    )

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    severity: Mapped[str] = mapped_column(String(20), nullable=False)

    source_host: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(45))
    username: Mapped[str | None] = mapped_column(String(255))

    correlation_basis: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    first_seen: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )
    last_seen: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )

    detection_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    rule_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    event_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False)

    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="open",
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    detection_links: Mapped[list["IncidentDetection"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved')",
            name="ck_incident_status",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_incident_severity",
        ),
        CheckConstraint(
            "last_seen >= first_seen",
            name="ck_incident_timestamp_order",
        ),
        Index("ix_incidents_severity", "severity"),
        Index("ix_incidents_status", "status"),
        Index("ix_incidents_first_seen", "first_seen"),
    )


class IncidentDetection(Base):
    """Many-to-many association between incidents and detections."""

    __tablename__ = "incident_detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
    )

    detection_id: Mapped[str] = mapped_column(
        ForeignKey("detections.detection_id", ondelete="CASCADE"),
        nullable=False,
    )

    incident: Mapped["IncidentRecord"] = relationship(
        back_populates="detection_links",
    )

    detection: Mapped["DetectionRecord"] = relationship(
        back_populates="incident_links",
    )

    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "detection_id",
            name="uq_incident_detection",
        ),
        Index("ix_incident_detections_detection_id", "detection_id"),
    )
