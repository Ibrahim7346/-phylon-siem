from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from engine.database.models import (
    DetectionRecord,
    IncidentRecord,
    IncidentDetection,
)
from engine.models.detection import Detection
from engine.models.incident import Incident


class DuplicateRecordError(Exception):
    """Raised when attempting to insert an existing record ID."""


class MissingDetectionError(Exception):
    """Raised when an incident references a detection that does not exist."""


class InconsistentIncidentEvidenceError(Exception):
    """Raised when incident evidence does not match its linked detections."""


def save_detection(
    session: Session,
    detection: Detection,
) -> DetectionRecord:
    """Persist a detection without silently overwriting existing records."""

    existing = session.get(
        DetectionRecord,
        detection.detection_id,
    )

    if existing is not None:
        raise DuplicateRecordError(
            f"Detection already exists: {detection.detection_id}"
        )

    record = DetectionRecord(
        detection_id=detection.detection_id,
        rule_id=detection.rule_id,
        title=detection.title,
        description=detection.description,
        severity=detection.severity.value,
        source_host=detection.source_host,
        source_ip=detection.source_ip,
        destination_ip=detection.destination_ip,
        username=detection.username,
        process_name=detection.process_name,
        event_category=detection.event_category,
        event_action=detection.event_action,
        first_seen=detection.first_seen,
        last_seen=detection.last_seen,
        event_count=detection.event_count,
        event_ids=detection.event_ids,
        attributes=detection.attributes,
    )

    session.add(record)
    session.flush()

    return record


def get_detection(
    session: Session,
    detection_id: str,
) -> DetectionRecord | None:
    """Retrieve a detection by its unique ID."""

    return session.get(DetectionRecord, detection_id)


def save_incident(
    session: Session,
    incident: Incident,
) -> IncidentRecord:
    """Persist an incident and link its existing detections."""

    existing = session.get(
        IncidentRecord,
        incident.incident_id,
    )

    if existing is not None:
        raise DuplicateRecordError(
            f"Incident already exists: {incident.incident_id}"
        )

    unique_detection_ids = set(incident.detection_ids)

    if len(unique_detection_ids) != len(incident.detection_ids):
        raise ValueError(
            "Incident contains duplicate detection IDs."
        )

    detection_records = session.scalars(
        select(DetectionRecord).where(
            DetectionRecord.detection_id.in_(unique_detection_ids)
        )
    ).all()

    found_ids = {
        record.detection_id for record in detection_records
    }

    missing_ids = unique_detection_ids - found_ids

    if missing_ids:
        raise MissingDetectionError(
            f"Incident references missing detections: {sorted(missing_ids)}"
        )

    # Validate that incident evidence agrees with its linked detections.
    expected_rule_ids = {
        record.rule_id for record in detection_records
    }
    supplied_rule_ids = set(incident.rule_ids)

    if len(supplied_rule_ids) != len(incident.rule_ids):
        raise InconsistentIncidentEvidenceError(
            "Incident contains duplicate rule IDs."
        )

    if supplied_rule_ids != expected_rule_ids:
        raise InconsistentIncidentEvidenceError(
            "Incident rule IDs do not match linked detection rule IDs."
        )

    expected_event_ids = {
        event_id
        for record in detection_records
        for event_id in record.event_ids
    }
    supplied_event_ids = set(incident.event_ids)

    if len(supplied_event_ids) != len(incident.event_ids):
        raise InconsistentIncidentEvidenceError(
            "Incident contains duplicate event IDs."
        )

    if supplied_event_ids != expected_event_ids:
        raise InconsistentIncidentEvidenceError(
            "Incident event IDs do not match linked detection event IDs."
        )

    record = IncidentRecord(
        incident_id=incident.incident_id,
        title=incident.title,
        description=incident.description,
        severity=incident.severity.value,
        source_host=incident.source_host,
        source_ip=incident.source_ip,
        username=incident.username,
        correlation_basis=incident.correlation_basis,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        detection_ids=incident.detection_ids,
        rule_ids=incident.rule_ids,
        event_ids=incident.event_ids,
    )

    session.add(record)
    session.flush()

    for detection_record in detection_records:
        session.add(
            IncidentDetection(
                incident_id=record.incident_id,
                detection_id=detection_record.detection_id,
            )
        )

    session.flush()

    return record


def get_incident(
    session: Session,
    incident_id: str,
) -> IncidentRecord | None:
    """Retrieve an incident with its linked detections."""

    statement = (
        select(IncidentRecord)
        .options(
            selectinload(IncidentRecord.detection_links)
            .selectinload(IncidentDetection.detection)
        )
        .where(IncidentRecord.incident_id == incident_id)
    )

    return session.scalars(statement).first()
