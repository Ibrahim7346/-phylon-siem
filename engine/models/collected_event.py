import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from engine.models.event import SecurityEvent


RawPayloadFormat = Literal["syslog", "json", "jsonl", "text"]


class CollectedEvent(BaseModel):
    """A normalized security event with its original source evidence."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    security_event: SecurityEvent
    raw_payload: str = Field(min_length=1)
    raw_payload_format: RawPayloadFormat
    source_id: str = Field(min_length=1, max_length=255)
    source_record_id: str = Field(min_length=1, max_length=4096)
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def verify_content_hash(self):
        expected_hash = hashlib.sha256(
            self.raw_payload.encode("utf-8")
        ).hexdigest()

        if self.content_hash != expected_hash:
            raise ValueError(
                "content_hash does not match the raw_payload"
            )

        return self

    @field_validator("raw_payload")
    @classmethod
    def raw_payload_must_not_be_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("raw_payload cannot be empty")
        return value

    @field_validator("source_id", "source_record_id")
    @classmethod
    def identifiers_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Source identifiers cannot be blank")
        return value

    @classmethod
    def from_source(
        cls,
        *,
        security_event: SecurityEvent,
        raw_payload: str,
        raw_payload_format: RawPayloadFormat,
        source_id: str,
        source_record_id: str,
    ) -> "CollectedEvent":
        """Build an envelope and calculate its raw-payload SHA-256 hash."""

        content_hash = hashlib.sha256(
            raw_payload.encode("utf-8")
        ).hexdigest()

        return cls(
            security_event=security_event,
            raw_payload=raw_payload,
            raw_payload_format=raw_payload_format,
            source_id=source_id,
            source_record_id=source_record_id,
            content_hash=content_hash,
        )
