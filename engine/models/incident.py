from datetime import datetime
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from engine.models.event import EventSeverity


class Incident(BaseModel):
    """A security incident formed from related detections."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(default_factory=lambda: str(uuid4()))

    title: str
    description: str

    severity: EventSeverity

    source_host: str | None = None
    source_ip: str | None = None
    username: str | None = None

    correlation_basis: str

    first_seen: datetime
    last_seen: datetime

    detection_ids: list[str] = Field(min_length=2)
    rule_ids: list[str] = Field(min_length=2)
    event_ids: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_timestamps(self):
        if self.first_seen.tzinfo is None or self.first_seen.utcoffset() is None:
            raise ValueError("first_seen must be timezone-aware")

        if self.last_seen.tzinfo is None or self.last_seen.utcoffset() is None:
            raise ValueError("last_seen must be timezone-aware")

        if self.last_seen < self.first_seen:
            raise ValueError("last_seen cannot be earlier than first_seen")

        return self
