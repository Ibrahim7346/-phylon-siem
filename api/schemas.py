from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent
from engine.models.incident import Incident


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


class ProcessingResponse(BaseModel):
    """Summary and results from processing an event batch."""

    detection_count: int
    incident_count: int
    detections: list[Detection]
    incidents: list[Incident]
