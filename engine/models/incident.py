from datetime import datetime
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from engine.models.event import EventSeverity


class Incident(BaseModel):
    """A security incident formed from related detections."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(
        default_factory=lambda: str(uuid4())
    )

    title: str
    description: str

    severity: EventSeverity

    source_ip: str
    username: str

    first_seen: datetime
    last_seen: datetime

    detection_ids: list[str] = Field(min_length=2)
    rule_ids: list[str] = Field(min_length=2)
    event_ids: list[str] = Field(min_length=1)
