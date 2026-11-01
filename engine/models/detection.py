from datetime import datetime
from uuid import uuid4
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)

from engine.models.event import EventSeverity


class Detection(BaseModel):
    """A flexible PHYLON detection generated from security evidence."""

    model_config = ConfigDict(extra="forbid")

    detection_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    rule_id: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1)

    severity: EventSeverity

    # Context fields are optional because not every detection
    # involves a network address or user account.
    source_host: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    process_name: str | None = None

    event_category: str | None = None
    event_action: str | None = None

    first_seen: datetime
    last_seen: datetime

    event_count: int = Field(ge=1)
    event_ids: list[str] = Field(min_length=1)

    attributes: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_timestamps(self):
        if (
            self.first_seen.tzinfo is None
            or self.first_seen.utcoffset() is None
        ):
            raise ValueError("first_seen must be timezone-aware")

        if (
            self.last_seen.tzinfo is None
            or self.last_seen.utcoffset() is None
        ):
            raise ValueError("last_seen must be timezone-aware")

        if self.last_seen < self.first_seen:
            raise ValueError(
                "last_seen cannot be earlier than first_seen"
            )

        return self
