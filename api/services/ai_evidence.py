"""Build bounded, allowlisted evidence snapshots for AI analysis."""

import hashlib
import json
from datetime import datetime
from typing import Any

from api.schemas import IncidentDetailResponse
from engine.ai.schemas import (
    EvidenceDetection,
    EvidenceEvent,
    EvidenceIncident,
    IncidentEvidenceSnapshot,
)

MAX_DETECTIONS = 50
MAX_EVENTS = 500
MAX_SNAPSHOT_BYTES = 256 * 1024


def _timestamp(value: datetime) -> str:
    """Serialize a timezone-aware timestamp consistently."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Evidence timestamps must be timezone-aware.")
    return value.isoformat()


def _require_unique(values: list[str], label: str) -> None:
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate {label} in incident evidence.")


def build_incident_evidence_snapshot(
    detail: IncidentDetailResponse,
) -> IncidentEvidenceSnapshot:
    """Build a bounded snapshot containing only approved evidence fields."""
    incident = detail.incident
    _require_unique(incident.detection_ids, "incident detection IDs")
    _require_unique(incident.rule_ids, "incident rule IDs")
    _require_unique(incident.event_ids, "incident event IDs")

    if len(detail.detections) > MAX_DETECTIONS:
        raise ValueError("Incident exceeds the AI detection evidence limit.")

    detection_ids = [item.detection_id for item in detail.detections]
    _require_unique(detection_ids, "detection IDs")

    if set(detection_ids) != set(incident.detection_ids):
        raise ValueError("Incident detection evidence is incomplete or inconsistent.")

    detections = []
    expected_event_ids = set()
    observed_rule_ids = []

    for item in detail.detections:
        _require_unique(item.event_ids, "detection event IDs")
        expected_event_ids.update(item.event_ids)
        observed_rule_ids.append(item.rule_id)

        detections.append(EvidenceDetection(
            detection_id=item.detection_id,
            rule_id=item.rule_id,
            title=item.title,
            description=item.description,
            severity=item.severity,
            source_host=item.source_host,
            source_ip=item.source_ip,
            destination_ip=item.destination_ip,
            username=item.username,
            process_name=item.process_name,
            event_category=item.event_category,
            event_action=item.event_action,
            first_seen=_timestamp(item.first_seen),
            last_seen=_timestamp(item.last_seen),
            event_count=item.event_count,
            event_ids=item.event_ids,
        ))

    _require_unique(observed_rule_ids, "detection rule IDs")

    if set(observed_rule_ids) != set(incident.rule_ids):
        raise ValueError("Incident rule evidence is incomplete or inconsistent.")

    if expected_event_ids != set(incident.event_ids):
        raise ValueError("Incident event evidence is incomplete or inconsistent.")

    event_records: dict[str, Any] = {}

    for detection in detail.detections:
        supplied_ids = []

        for record in detection.events:
            event_id = record.event_id
            supplied_ids.append(event_id)

            if event_id not in detection.event_ids:
                raise ValueError("Unexpected event linked to detection.")

            if (
                len(record.content_hash) != 64
                or any(char not in "0123456789abcdef" for char in record.content_hash)
            ):
                raise ValueError("Invalid stored event content hash.")

            existing = event_records.get(event_id)

            if existing is not None:
                if (
                    existing.content_hash != record.content_hash
                    or existing.normalized_payload != record.normalized_payload
                ):
                    raise ValueError("Conflicting records for the same event.")
            else:
                event_records[event_id] = record

        _require_unique(supplied_ids, "supplied event IDs")

        if set(supplied_ids) != set(detection.event_ids):
            raise ValueError("Detection event evidence is incomplete.")

    if set(event_records) != expected_event_ids:
        raise ValueError("Incident event records are incomplete.")

    if len(event_records) > MAX_EVENTS:
        raise ValueError("Incident exceeds the AI event evidence limit.")

    events = []

    for event_id in sorted(event_records):
        record = event_records[event_id]
        payload = record.normalized_payload

        if not isinstance(payload, dict) or payload.get("event_id") != event_id:
            raise ValueError("Stored normalized event identity is inconsistent.")

        timestamp = datetime.fromisoformat(payload["timestamp"])
        event = EvidenceEvent(
            event_id=event_id,
            source_type=payload["source_type"],
            timestamp=_timestamp(timestamp),
            source_host=payload.get("source_host"),
            event_category=payload["event_category"],
            event_action=payload["event_action"],
            source_ip=payload.get("source_ip"),
            destination_ip=payload.get("destination_ip"),
            source_port=payload.get("source_port"),
            destination_port=payload.get("destination_port"),
            username=payload.get("username"),
            process_name=payload.get("process_name"),
            severity=payload["severity"],
            rule_id=payload.get("rule_id"),
        )
        events.append(event)

    evidence_incident = EvidenceIncident(
        incident_id=incident.incident_id,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        source_host=incident.source_host,
        source_ip=incident.source_ip,
        username=incident.username,
        correlation_basis=incident.correlation_basis,
        first_seen=_timestamp(incident.first_seen),
        last_seen=_timestamp(incident.last_seen),
        status=incident.status,
        detection_ids=incident.detection_ids,
        rule_ids=incident.rule_ids,
        event_ids=incident.event_ids,
    )

    snapshot = IncidentEvidenceSnapshot(
        snapshot_version="1",
        incident=evidence_incident,
        detections=detections,
        events=events,
    )

    serialized = json.dumps(
        snapshot.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    if len(serialized) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Incident evidence snapshot exceeds the size limit.")

    return snapshot


def hash_incident_evidence_snapshot(
    snapshot: IncidentEvidenceSnapshot,
) -> str:
    """Return the SHA-256 hash of canonical snapshot JSON."""
    serialized = json.dumps(
        snapshot.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(serialized).hexdigest()
