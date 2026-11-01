from datetime import datetime
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from engine.models.event import EventSeverity


class Detection(BaseModel):
    """A PHYLON detection generated from security event evidence."""

    model_config = ConfigDict(extra="forbid")

    detection_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    rule_id: str
    title: str
    description: str

    severity: EventSeverity

    source_ip: str
    username: str

    first_seen: datetime
    last_seen: datetime

    event_count: int = Field(ge=1)
    event_ids: list[str]
