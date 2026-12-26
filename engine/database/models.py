from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DDL,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    text,
    UniqueConstraint,
    event,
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
        String(68),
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

    event_links: Mapped[list["DetectionEvent"]] = relationship(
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


class CollectorCheckpoint(Base):
    """Persistent position of a log collector."""

    __tablename__ = "collector_checkpoints"

    source_id: Mapped[str] = mapped_column(
        String(255),
        primary_key=True,
    )

    device_id: Mapped[int | None] = mapped_column(BigInteger)
    inode: Mapped[int | None] = mapped_column(BigInteger)

    byte_offset: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
    )

    content_fingerprint: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    journal_cursor: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    checkpoint_data: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
    )

    revision: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    __table_args__ = (
        CheckConstraint(
            "byte_offset >= 0",
            name="ck_collector_checkpoint_byte_offset",
        ),
        CheckConstraint(
            "revision >= 0",
            name="ck_collector_checkpoint_revision",
        ),
    )


class EventRecord(Base):
    """Persistent raw and normalized representation of a security event."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(
        String(255),
        primary_key=True,
    )

    source_id: Mapped[str] = mapped_column(String(255), nullable=False)
    source_record_id: Mapped[str] = mapped_column(Text, nullable=False)
    source_type: Mapped[str] = mapped_column(String(100), nullable=False)

    event_timestamp: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )

    received_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload_format: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    normalized_payload: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
    )

    content_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    record_integrity_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    schema_version: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="1.0",
    )

    detection_links: Mapped[list["DetectionEvent"]] = relationship(
        back_populates="event",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        UniqueConstraint(
            "source_id",
            "source_record_id",
            name="uq_event_source_record",
        ),
        Index("ix_events_event_timestamp", "event_timestamp"),
        Index("ix_events_source_id", "source_id"),
        Index("ix_events_source_type", "source_type"),
    )


class DetectionEvent(Base):
    """Many-to-many association between detections and source events."""

    __tablename__ = "detection_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    detection_id: Mapped[str] = mapped_column(
        ForeignKey("detections.detection_id", ondelete="CASCADE"),
        nullable=False,
    )

    event_id: Mapped[str] = mapped_column(
        ForeignKey("events.event_id", ondelete="CASCADE"),
        nullable=False,
    )

    detection: Mapped["DetectionRecord"] = relationship(
        back_populates="event_links",
    )

    event: Mapped["EventRecord"] = relationship(
        back_populates="detection_links",
    )

    __table_args__ = (
        UniqueConstraint(
            "detection_id",
            "event_id",
            name="uq_detection_event",
        ),
        Index("ix_detection_events_event_id", "event_id"),
    )


class IncidentAuditEvent(Base):
    """Append-only audit history for an incident."""

    __tablename__ = "incident_audit_events"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
    )

    event_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    actor_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    actor_id: Mapped[str | None] = mapped_column(String(255))

    occurred_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    details: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    __table_args__ = (
        CheckConstraint(
            "length(event_type) > 0",
            name="ck_incident_audit_event_type",
        ),
        CheckConstraint(
            "actor_type IN ('system', 'analyst')",
            name="ck_incident_audit_actor_type",
        ),
        Index(
            "ix_incident_audit_timeline",
            "incident_id",
            "occurred_at",
            "id",
        ),
    )


# SQLite-level protection: audit records cannot be updated or deleted.
event.listen(
    IncidentAuditEvent.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_incident_audit_events_no_update
        BEFORE UPDATE ON incident_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Incident audit events are immutable');
        END
    """).execute_if(dialect="sqlite"),
)

event.listen(
    IncidentAuditEvent.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_incident_audit_events_no_delete
        BEFORE DELETE ON incident_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Incident audit events are immutable');
        END
    """).execute_if(dialect="sqlite"),
)


class SecurityAuditEvent(Base):
    """Append-only audit history for authentication and administration."""

    __tablename__ = "security_audit_events"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    actor_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=True,
    )

    target_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=True,
    )

    action: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    outcome: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="success",
    )

    occurred_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    details: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    previous_integrity_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    integrity_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    __table_args__ = (
        CheckConstraint(
            "length(action) > 0",
            name="ck_security_audit_action",
        ),
        CheckConstraint(
            "outcome IN ('success', 'failure')",
            name="ck_security_audit_outcome",
        ),
        Index(
            "ix_security_audit_actor_timeline",
            "actor_user_id",
            "occurred_at",
            "id",
        ),
        Index(
            "ix_security_audit_target_timeline",
            "target_user_id",
            "occurred_at",
            "id",
        ),
    )


event.listen(
    SecurityAuditEvent.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_security_audit_events_no_update
        BEFORE UPDATE ON security_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Security audit events are immutable');
        END
    """).execute_if(dialect="sqlite"),
)

event.listen(
    SecurityAuditEvent.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_security_audit_events_no_delete
        BEFORE DELETE ON security_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Security audit events are immutable');
        END
    """).execute_if(dialect="sqlite"),
)


class AnalystUser(Base):
    """Authenticated PHYLON analyst account."""

    __tablename__ = "analyst_users"

    user_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    username: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="analyst",
    )

    enabled: Mapped[bool] = mapped_column(
        nullable=False,
        default=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    last_login_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )

    __table_args__ = (
        CheckConstraint(
            "length(username) BETWEEN 3 AND 64",
            name="ck_analyst_username_length",
        ),
        CheckConstraint(
            "username = lower(username)",
            name="ck_analyst_username_lowercase",
        ),
        CheckConstraint(
            "username = trim(username)",
            name="ck_analyst_username_trimmed",
        ),
        CheckConstraint(
            "length(password_hash) > 0",
            name="ck_analyst_password_hash_nonempty",
        ),
        CheckConstraint(
            "role IN ('admin', 'analyst', 'read_only')",
            name="ck_analyst_role",
        ),
    )


class AnalystSession(Base):
    """Revocable analyst bearer session; raw tokens are never stored."""

    __tablename__ = "analyst_sessions"

    token_hash: Mapped[str] = mapped_column(
        String(64),
        primary_key=True,
    )

    user_id: Mapped[str] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )

    last_used_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )

    __table_args__ = (
        CheckConstraint(
            "length(token_hash) = 64",
            name="ck_analyst_session_token_hash_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_analyst_session_expiry",
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_analyst_session_revocation",
        ),
        Index("ix_analyst_sessions_user_id", "user_id"),
        Index("ix_analyst_sessions_expires_at", "expires_at"),
    )



class IngestionToken(Base):
    """Scoped API credential for submitting event batches; raw token is never stored."""

    __tablename__ = "ingestion_tokens"

    token_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    label: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    token_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
    )

    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    expires_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
    )

    last_used_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )

    __table_args__ = (
        CheckConstraint(
            "length(label) BETWEEN 1 AND 100",
            name="ck_ingestion_token_label_length",
        ),
        CheckConstraint(
            "label = trim(label)",
            name="ck_ingestion_token_label_trimmed",
        ),
        CheckConstraint(
            "length(token_hash) = 64",
            name="ck_ingestion_token_hash_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_ingestion_token_expiry",
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_ingestion_token_revocation",
        ),
        Index("ix_ingestion_tokens_creator", "created_by_user_id"),
        Index("ix_ingestion_tokens_expiry", "expires_at"),
    )


class ConnectorRegistry(Base):
    """Administrative registry for configured external security connectors."""

    __tablename__ = "connector_registry"

    connector_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        unique=True,
    )

    connector_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    configuration: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    created_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=False,
    )

    __table_args__ = (
        CheckConstraint(
            "length(name) BETWEEN 1 AND 100",
            name="ck_connector_registry_name_length",
        ),
        CheckConstraint(
            "name = trim(name)",
            name="ck_connector_registry_name_trimmed",
        ),
        CheckConstraint(
            "length(connector_type) BETWEEN 1 AND 64",
            name="ck_connector_registry_type_length",
        ),
        CheckConstraint(
            "connector_type = trim(connector_type)",
            name="ck_connector_registry_type_trimmed",
        ),
    )


class DetectionRuleSetting(Base):
    """Persisted administrator override for a built-in detection rule."""

    __tablename__ = "detection_rule_settings"

    rule_id: Mapped[str] = mapped_column(
        String(100),
        primary_key=True,
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    threshold: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )

    window_seconds: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
        default=None,
    )

    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    updated_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=False,
    )


class AIAnalysisRecord(Base):
    """Immutable, evidence-grounded AI analysis of a PHYLON incident."""

    __tablename__ = "ai_analysis_records"

    analysis_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
    )

    requested_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("analyst_users.user_id", ondelete="RESTRICT"),
        nullable=False,
    )

    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    prompt_version: Mapped[str] = mapped_column(
        String(40),
        nullable=False,
    )

    evidence_snapshot_version: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    evidence_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
    )

    evidence_snapshot_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    result: Mapped[dict[str, Any] | None] = mapped_column(
        JSON(none_as_null=True),
        nullable=True,
        default=None,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    failure_code: Mapped[str | None] = mapped_column(String(50))

    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utc_now,
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('succeeded', 'failed')",
            name="ck_ai_analysis_status",
        ),
        CheckConstraint(
            "length(provider) BETWEEN 1 AND 64",
            name="ck_ai_analysis_provider_length",
        ),
        CheckConstraint(
            "length(model) BETWEEN 1 AND 128",
            name="ck_ai_analysis_model_length",
        ),
        CheckConstraint(
            "length(prompt_version) BETWEEN 1 AND 40",
            name="ck_ai_analysis_prompt_version_length",
        ),
        CheckConstraint(
            "length(evidence_snapshot_version) BETWEEN 1 AND 20",
            name="ck_ai_analysis_snapshot_version_length",
        ),
        CheckConstraint(
            "length(evidence_snapshot_hash) = 64",
            name="ck_ai_analysis_snapshot_hash",
        ),
        CheckConstraint(
            "(status = 'succeeded' AND result IS NOT NULL "
            "AND failure_code IS NULL) OR "
            "(status = 'failed' AND result IS NULL "
            "AND failure_code IS NOT NULL)",
            name="ck_ai_analysis_failure_state",
        ),
        Index(
            "ix_ai_analysis_incident_timeline",
            "incident_id",
            "created_at",
        ),
        Index(
            "ix_ai_analysis_requester_timeline",
            "requested_by_user_id",
            "created_at",
        ),
    )


event.listen(
    AIAnalysisRecord.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_ai_analysis_records_no_update
        BEFORE UPDATE ON ai_analysis_records
        BEGIN
            SELECT RAISE(ABORT, 'AI analysis records are immutable');
        END
    """).execute_if(dialect="sqlite"),
)

event.listen(
    AIAnalysisRecord.__table__,
    "after_create",
    DDL("""
        CREATE TRIGGER IF NOT EXISTS
        trg_ai_analysis_records_no_delete
        BEFORE DELETE ON ai_analysis_records
        BEGIN
            SELECT RAISE(ABORT, 'AI analysis records are immutable');
        END
    """).execute_if(dialect="sqlite"),
)
