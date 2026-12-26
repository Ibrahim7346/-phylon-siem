from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent
from engine.models.incident import Incident
from engine.ai.schemas import AIAnalysisResult


class EventBatchRequest(BaseModel):
    """Request containing a batch of security events."""

    events: list[SecurityEvent] = Field(
        min_length=1,
        max_length=500,
    )


class EventRecordResponse(BaseModel):
    """Public API representation of a stored security event."""

    model_config = ConfigDict(from_attributes=True)

    event_id: str
    source_id: str
    source_record_id: str
    source_type: str
    event_timestamp: datetime
    received_at: datetime
    raw_payload_format: str
    normalized_payload: dict[str, Any]
    content_hash: str
    schema_version: str


class EventRecordDetailResponse(EventRecordResponse):
    """Stored event including its original collected payload."""

    raw_payload: str


class HealthResponse(BaseModel):
    status: str


class AnalystLoginRequest(BaseModel):
    """Credentials submitted for analyst authentication."""

    username: str = Field(min_length=1, max_length=64)
    password: SecretStr



class AnalystPasswordChangeRequest(BaseModel):
    """Current and replacement passwords for an authenticated analyst."""

    current_password: SecretStr
    new_password: SecretStr


class AnalystResponse(BaseModel):
    """Safe public representation of an authenticated analyst."""

    model_config = ConfigDict(from_attributes=True)

    user_id: str
    username: str
    role: Literal["admin", "analyst", "read_only"]
    created_at: datetime
    last_login_at: datetime | None



class AnalystCreateRequest(BaseModel):
    """Credentials and role for an administrator-created analyst account."""

    username: str = Field(min_length=3, max_length=64)
    password: SecretStr
    role: Literal["admin", "analyst", "read_only"] = "analyst"


class AnalystUpdateRequest(BaseModel):
    """Optional account fields an administrator may update."""

    role: Literal["admin", "analyst", "read_only"] | None = None
    enabled: bool | None = None


class DetectionRuleUpdateRequest(BaseModel):
    """Administrator request to update a detection rule."""

    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=2, le=1000)
    window_seconds: int | None = Field(default=None, ge=1, le=86400)


class DetectionRuleResponse(BaseModel):
    """Public representation of a built-in detection rule."""

    rule_id: str
    name: str
    description: str
    data_source: str
    default_enabled: bool
    enabled: bool
    default_threshold: int | None
    default_window_seconds: int | None
    threshold: int | None
    window_seconds: int | None


class AnalystAdminResponse(BaseModel):
    """Safe administrative representation of an analyst account."""

    model_config = ConfigDict(from_attributes=True)

    user_id: str
    username: str
    role: Literal["admin", "analyst", "read_only"]
    enabled: bool
    created_at: datetime
    last_login_at: datetime | None


class AnalystTokenResponse(BaseModel):
    """Bearer session token returned after successful authentication."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: datetime
    analyst: AnalystResponse


class AnalystLogoutResponse(BaseModel):
    """Confirmation of analyst session termination."""

    message: str



class AnalystPasswordChangeResponse(BaseModel):
    """Confirmation of a successful password change."""

    message: str


class DetectionResponse(BaseModel):
    """Public API representation of a stored detection."""

    model_config = ConfigDict(from_attributes=True)

    detection_id: str
    rule_id: str
    title: str
    description: str
    severity: EventSeverity

    source_host: str | None
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    process_name: str | None

    event_category: str | None
    event_action: str | None

    first_seen: datetime
    last_seen: datetime
    event_count: int
    event_ids: list[str]
    attributes: dict[str, Any]
    created_at: datetime


class DetectionDetailResponse(DetectionResponse):
    """Detection with its supporting stored event evidence."""

    events: list[EventRecordResponse]


class IncidentResponse(BaseModel):
    """Public API representation of a stored incident."""

    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    title: str
    description: str
    severity: EventSeverity

    source_host: str | None
    source_ip: str | None
    username: str | None

    correlation_basis: str
    first_seen: datetime
    last_seen: datetime

    detection_ids: list[str]
    rule_ids: list[str]
    event_ids: list[str]

    status: Literal["open", "investigating", "resolved"]
    created_at: datetime


class IncidentStatusCounts(BaseModel):
    """System-wide incident counts grouped by workflow status."""

    open: int = Field(ge=0)
    investigating: int = Field(ge=0)
    resolved: int = Field(ge=0)


class IncidentSeverityCounts(BaseModel):
    """System-wide incident counts grouped by severity."""

    info: int = Field(ge=0)
    low: int = Field(ge=0)
    medium: int = Field(ge=0)
    high: int = Field(ge=0)
    critical: int = Field(ge=0)


class IncidentStatisticsResponse(BaseModel):
    """System-wide incident statistics independent of pagination."""

    total: int = Field(ge=0)
    statuses: IncidentStatusCounts
    severity: IncidentSeverityCounts


class IncidentAuditEventResponse(BaseModel):
    """Public API representation of an immutable incident audit event."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    event_type: str
    actor_type: Literal["system", "analyst"]
    actor_id: str | None
    occurred_at: datetime
    details: dict[str, Any]


class IncidentDetailResponse(BaseModel):
    """Complete investigation view for an incident."""

    incident: IncidentResponse
    detections: list[DetectionDetailResponse]
    timeline: list[IncidentAuditEventResponse]


class ProcessingResponse(BaseModel):
    """Summary and results from processing an event batch."""

    detection_count: int
    incident_count: int
    detections: list[Detection]
    incidents: list[Incident]


class WazuhJSONLConfiguration(BaseModel):
    """Validated configuration for the Wazuh JSONL adapter."""

    model_config = ConfigDict(extra="forbid")

    jsonl_path: str = Field(min_length=1, max_length=4096)
    manager_name: str | None = Field(
        default=None,
        min_length=1,
        max_length=100,
    )

    @field_validator("jsonl_path")
    @classmethod
    def validate_jsonl_path(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("jsonl_path cannot be empty or whitespace.")
        return value

    @field_validator("manager_name")
    @classmethod
    def validate_manager_name(cls, value: str | None) -> str | None:
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("manager_name cannot be empty or whitespace.")
        return value


class ConnectorCreateRequest(BaseModel):
    """Administrator request to register a supported connector."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    connector_type: Literal["wazuh_jsonl"]
    enabled: bool = False
    configuration: WazuhJSONLConfiguration

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name cannot be empty or whitespace.")
        return value


class ConnectorUpdateRequest(BaseModel):
    """Administrator request to update mutable connector settings."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=100)
    enabled: bool | None = None
    configuration: WazuhJSONLConfiguration | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("name cannot be empty or whitespace.")
        return value


class ConnectorResponse(BaseModel):
    """Safe public representation of a registered connector."""

    model_config = ConfigDict(from_attributes=True)

    connector_id: str
    name: str
    connector_type: Literal["wazuh_jsonl"]
    enabled: bool
    configuration: WazuhJSONLConfiguration
    created_at: datetime
    updated_at: datetime



class ConnectorRuntimeResponse(BaseModel):
    """Safe public representation of connector runtime health."""

    connector_id: str
    name: str
    status: Literal[
        "starting",
        "running",
        "degraded",
        "failed",
        "stopped",
        "not_running",
    ]
    last_run_at: datetime | None
    last_success_at: datetime | None
    consecutive_failures: int = Field(ge=0)


class IngestionTokenCreateRequest(BaseModel):
    """Administrator request to create an event-ingestion credential."""

    label: str = Field(min_length=1, max_length=100)
    expires_in_days: int = Field(default=90, ge=1, le=365)


class IngestionTokenCreatedResponse(BaseModel):
    """One-time response containing a newly created token secret."""

    token_id: str
    label: str
    token: str
    created_at: datetime
    expires_at: datetime


class IngestionTokenResponse(BaseModel):
    """Safe metadata representation of an ingestion credential."""

    model_config = ConfigDict(from_attributes=True)

    token_id: str
    label: str
    created_by_user_id: str
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None



class AIAnalysisResponse(BaseModel):
    """Safe API representation of a persisted AI analysis."""
    model_config = ConfigDict(from_attributes=True)

    analysis_id: str
    incident_id: str
    provider: str
    model: str
    prompt_version: str
    evidence_snapshot_version: str
    evidence_snapshot_hash: str
    status: Literal["succeeded", "failed"]
    failure_code: str | None
    result: AIAnalysisResult | None
    created_at: datetime
