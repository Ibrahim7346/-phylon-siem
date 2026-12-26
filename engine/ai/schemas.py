"""Strict, provider-independent contracts for AI security analysis."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from engine.models.event import EventSeverity


class AIContract(BaseModel):
    """Shared validation policy for AI contracts."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        frozen=True,
    )


class EvidenceReference(AIContract):
    """Reference to evidence included in an analysis snapshot."""

    evidence_type: Literal["event", "detection"]
    evidence_id: str = Field(min_length=1, max_length=255)


class AIFinding(AIContract):
    """An evidence-supported analytical finding."""

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    severity: EventSeverity
    confidence: Literal["low", "medium", "high"]
    evidence_references: list[EvidenceReference] = Field(
        min_length=1,
        max_length=50,
    )

    @model_validator(mode="after")
    def references_must_be_unique(self):
        references = [
            (item.evidence_type, item.evidence_id)
            for item in self.evidence_references
        ]
        if len(references) != len(set(references)):
            raise ValueError("Evidence references must be unique.")
        return self


class AIAnalysisResult(AIContract):
    """Structured, read-only security analysis returned by a provider."""

    summary: str = Field(min_length=1, max_length=4000)
    findings: list[AIFinding] = Field(min_length=1, max_length=30)
    uncertainties: list[str] = Field(
        default_factory=list,
        max_length=20,
    )
    recommended_steps: list[str] = Field(
        default_factory=list,
        max_length=20,
    )

    @model_validator(mode="after")
    def validate_text_items(self):
        for item in self.uncertainties:
            if not item or len(item) > 1000:
                raise ValueError(
                    "Each uncertainty must contain 1–1000 characters."
                )

        for item in self.recommended_steps:
            if not item or len(item) > 1000:
                raise ValueError(
                    "Each recommended step must contain 1–1000 characters."
                )

        return self


class EvidenceEvent(AIContract):
    """Allowlisted normalized event evidence."""

    event_id: str = Field(min_length=1, max_length=255)
    source_type: str = Field(min_length=1, max_length=100)
    timestamp: str = Field(min_length=1, max_length=40)
    source_host: str | None = Field(default=None, max_length=255)
    event_category: str = Field(min_length=1, max_length=100)
    event_action: str = Field(min_length=1, max_length=100)
    source_ip: str | None = Field(default=None, max_length=100)
    destination_ip: str | None = Field(default=None, max_length=100)
    source_port: int | None = Field(default=None, ge=1, le=65535)
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    severity: EventSeverity
    rule_id: str | None = Field(default=None, max_length=100)


class EvidenceDetection(AIContract):
    """Allowlisted detection metadata and event relationships."""

    detection_id: str = Field(min_length=1, max_length=255)
    rule_id: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=2000)
    severity: EventSeverity
    source_host: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=100)
    destination_ip: str | None = Field(default=None, max_length=100)
    username: str | None = Field(default=None, max_length=255)
    process_name: str | None = Field(default=None, max_length=255)
    event_category: str | None = Field(default=None, max_length=100)
    event_action: str | None = Field(default=None, max_length=100)
    first_seen: str = Field(min_length=1, max_length=40)
    last_seen: str = Field(min_length=1, max_length=40)
    event_count: int = Field(ge=1)
    event_ids: list[str] = Field(min_length=1, max_length=500)


class EvidenceIncident(AIContract):
    """Allowlisted incident metadata."""

    incident_id: str = Field(min_length=1, max_length=255)
    title: str = Field(min_length=1, max_length=255)
    description: str = Field(min_length=1, max_length=2000)
    severity: EventSeverity
    source_host: str | None = Field(default=None, max_length=255)
    source_ip: str | None = Field(default=None, max_length=100)
    username: str | None = Field(default=None, max_length=255)
    correlation_basis: str = Field(min_length=1, max_length=100)
    first_seen: str = Field(min_length=1, max_length=40)
    last_seen: str = Field(min_length=1, max_length=40)
    status: Literal["open", "investigating", "resolved"]
    detection_ids: list[str] = Field(min_length=2, max_length=50)
    rule_ids: list[str] = Field(min_length=2, max_length=50)
    event_ids: list[str] = Field(min_length=1, max_length=500)


class IncidentEvidenceSnapshot(AIContract):
    """Versioned, bounded evidence supplied to an AI provider."""

    snapshot_version: Literal["1"]
    incident: EvidenceIncident
    detections: list[EvidenceDetection] = Field(min_length=2, max_length=50)
    events: list[EvidenceEvent] = Field(min_length=1, max_length=500)
