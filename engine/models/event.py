from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


class EventSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    """
    PHYLON's standard representation of a security event.

    Events from different collectors will eventually be converted
    into this structure before detection and correlation.
    """

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    schema_version: str = "1.0"

    event_id: str = Field(min_length=1, max_length=255)
    timestamp: datetime

    source_host: str = Field(min_length=1, max_length=255)
    source_type: str = Field(min_length=1, max_length=100)

    event_category: str = Field(min_length=1, max_length=100)
    event_action: str = Field(min_length=1, max_length=100)

    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None

    source_port: int | None = Field(default=None, ge=1, le=65535)
    destination_port: int | None = Field(default=None, ge=1, le=65535)

    username: str | None = None
    process_name: str | None = None

    severity: EventSeverity = EventSeverity.INFO

    rule_id: str | None = None
    raw_event_reference: str | None = None

    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must include timezone information")

        return value
