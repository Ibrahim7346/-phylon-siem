from dataclasses import dataclass
import hashlib
import json
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from engine.database.models import (
    DetectionRecord,
    IncidentRecord,
    IncidentDetection,
    CollectorCheckpoint,
    ConnectorRegistry,
    EventRecord,
    DetectionEvent,
    IncidentAuditEvent,
    utc_now,
)
from engine.models.detection import Detection
from engine.models.collected_event import CollectedEvent
from engine.models.incident import Incident
from engine.database.integrity import (
    calculate_event_record_integrity_hash,
)


@dataclass(frozen=True)
class CheckpointSnapshot:
    """Immutable checkpoint state used for optimistic concurrency control."""

    source_id: str
    device_id: int | None
    inode: int | None
    byte_offset: int
    content_fingerprint: str | None
    journal_cursor: str | None
    _checkpoint_data_json: str
    revision: int

    @property
    def checkpoint_data(self) -> dict[str, Any]:
        """Return a fresh copy of the checkpoint state."""
        return json.loads(self._checkpoint_data_json)


class CheckpointConflictError(Exception):
    """Raised when a checkpoint changed after a collector read it."""


class EventIntegrityError(Exception):
    """Raised when persisted raw event evidence fails hash verification."""


def verify_event_record_integrity(record: EventRecord) -> None:
    """Verify raw evidence and the complete persisted event record."""

    expected_content_hash = hashlib.sha256(
        record.raw_payload.encode("utf-8")
    ).hexdigest()

    if record.content_hash != expected_content_hash:
        raise EventIntegrityError(
            "Stored event evidence failed integrity verification."
        )

    try:
        expected_record_hash = calculate_event_record_integrity_hash(
            event_id=record.event_id,
            source_id=record.source_id,
            source_record_id=record.source_record_id,
            source_type=record.source_type,
            event_timestamp=record.event_timestamp,
            received_at=record.received_at,
            raw_payload=record.raw_payload,
            raw_payload_format=record.raw_payload_format,
            normalized_payload=record.normalized_payload,
            content_hash=record.content_hash,
            schema_version=record.schema_version,
        )
    except (TypeError, ValueError):
        raise EventIntegrityError(
            "Stored event evidence failed integrity verification."
        ) from None

    if (
        not record.record_integrity_hash
        or record.record_integrity_hash != expected_record_hash
    ):
        raise EventIntegrityError(
            "Stored event evidence failed integrity verification."
        )


def checkpoint_snapshot(
    checkpoint: CollectorCheckpoint | None,
) -> CheckpointSnapshot | None:
    """Create an immutable snapshot of a persisted checkpoint."""

    if checkpoint is None:
        return None

    return CheckpointSnapshot(
        source_id=checkpoint.source_id,
        device_id=checkpoint.device_id,
        inode=checkpoint.inode,
        byte_offset=checkpoint.byte_offset,
        content_fingerprint=checkpoint.content_fingerprint,
        journal_cursor=checkpoint.journal_cursor,
        _checkpoint_data_json=json.dumps(
            checkpoint.checkpoint_data,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ),
        revision=checkpoint.revision,
    )


def _checkpoint_snapshot_conditions(
    expected: CheckpointSnapshot,
):
    """Build NULL-safe SQL conditions matching a checkpoint snapshot."""

    conditions = [
        CollectorCheckpoint.source_id == expected.source_id,
        CollectorCheckpoint.byte_offset == expected.byte_offset,
        CollectorCheckpoint.revision == expected.revision,
    ]

    for column, value in (
        (CollectorCheckpoint.device_id, expected.device_id),
        (CollectorCheckpoint.inode, expected.inode),
        (
            CollectorCheckpoint.content_fingerprint,
            expected.content_fingerprint,
        ),
        (CollectorCheckpoint.journal_cursor, expected.journal_cursor),
    ):
        conditions.append(
            column.is_(None) if value is None else column == value
        )

    return conditions


def _insert_checkpoint(
    session: Session,
    checkpoint: CollectorCheckpoint,
) -> CollectorCheckpoint:
    """Insert a first checkpoint, detecting a competing insertion."""

    session.add(checkpoint)

    try:
        session.flush()
    except IntegrityError as exc:
        raise CheckpointConflictError(
            f"Checkpoint was concurrently created: {checkpoint.source_id}"
        ) from exc

    return checkpoint


class DuplicateRecordError(Exception):
    """Raised when attempting to insert an existing record ID."""


class MissingDetectionError(Exception):
    """Raised when an incident references a detection that does not exist."""


class MissingEventError(Exception):
    """Raised when a detection references an event that is not persisted."""


class InconsistentIncidentEvidenceError(Exception):
    """Raised when incident evidence does not match its linked detections."""

class IncidentResolvedError(Exception):
    """Raised when attempting to enrich a resolved incident."""

class DetectionAlreadyAssignedError(Exception):
    """Raised when a detection is already linked to another incident."""

class IncidentCorrelationMismatchError(Exception):
    """Raised when new evidence conflicts with an incident identity."""



def save_event(
    session: Session,
    collected_event: CollectedEvent,
) -> tuple[EventRecord, bool]:
    """Persist a raw event once per source record.

    Source identity is the idempotency key. Returns the existing or
    newly created record and whether it was newly created.
    """

    expected_hash = hashlib.sha256(
        collected_event.raw_payload.encode("utf-8")
    ).hexdigest()

    if collected_event.content_hash != expected_hash:
        raise ValueError(
            "content_hash does not match the raw_payload"
        )

    existing = session.scalars(
        select(EventRecord).where(
            EventRecord.source_id == collected_event.source_id,
            EventRecord.source_record_id == collected_event.source_record_id,
        )
    ).first()

    if existing is not None:
        verify_event_record_integrity(existing)
        return existing, False

    conflicting_event = session.get(
        EventRecord,
        collected_event.security_event.event_id,
    )

    if conflicting_event is not None:
        raise DuplicateRecordError(
            "Event ID already belongs to another source record: "
            f"{collected_event.security_event.event_id}"
        )

    security_event = collected_event.security_event

    record = EventRecord(
        event_id=security_event.event_id,
        source_id=collected_event.source_id,
        source_record_id=collected_event.source_record_id,
        source_type=security_event.source_type,
        event_timestamp=security_event.timestamp,
        received_at=utc_now(),
        raw_payload=collected_event.raw_payload,
        raw_payload_format=collected_event.raw_payload_format,
        normalized_payload=security_event.model_dump(mode="json"),
        content_hash=collected_event.content_hash,
        schema_version=security_event.schema_version,
    )

    record.record_integrity_hash = (
        calculate_event_record_integrity_hash(
            event_id=record.event_id,
            source_id=record.source_id,
            source_record_id=record.source_record_id,
            source_type=record.source_type,
            event_timestamp=record.event_timestamp,
            received_at=record.received_at,
            raw_payload=record.raw_payload,
            raw_payload_format=record.raw_payload_format,
            normalized_payload=record.normalized_payload,
            content_hash=record.content_hash,
            schema_version=record.schema_version,
        )
    )

    session.add(record)
    session.flush()

    return record, True



def link_detection_events(
    session: Session,
    detection_record: DetectionRecord,
    event_ids: list[str],
) -> int:
    """Idempotently link a detection to all of its persisted source events.

    Raises MissingEventError if any referenced event does not exist.
    Returns the number of newly created associations.
    """

    unique_event_ids = set(event_ids)

    if not unique_event_ids:
        raise ValueError("A detection must reference at least one event")

    event_records = session.scalars(
        select(EventRecord).where(
            EventRecord.event_id.in_(unique_event_ids)
        )
    ).all()

    records_by_id = {
        record.event_id: record
        for record in event_records
    }

    missing_ids = unique_event_ids - records_by_id.keys()
    if missing_ids:
        raise MissingEventError(
            "Detection references events that are not persisted: "
            + ", ".join(sorted(missing_ids))
        )

    existing_links = set(
        session.scalars(
            select(DetectionEvent.event_id).where(
                DetectionEvent.detection_id
                == detection_record.detection_id,
                DetectionEvent.event_id.in_(unique_event_ids),
            )
        ).all()
    )

    created = 0
    for event_id in sorted(unique_event_ids - existing_links):
        session.add(
            DetectionEvent(
                detection_id=detection_record.detection_id,
                event_id=event_id,
            )
        )
        created += 1

    if created:
        session.flush()

    return created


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



def save_detection_if_absent(
    session: Session,
    detection: Detection,
) -> tuple[DetectionRecord, bool]:
    """Persist a detection only if it does not already exist.

    Returns the database record and whether it was newly created.
    """

    existing = session.get(
        DetectionRecord,
        detection.detection_id,
    )

    if existing is not None:
        return existing, False

    # SQLite's legacy transaction mode may issue SAVEPOINT before a
    # real database transaction has begun. In that case, releasing the
    # savepoint can commit the insert independently of the outer
    # SQLAlchemy transaction. Ensure the SQLite transaction is active
    # before creating the nested savepoint.
    connection = session.connection()

    if connection.dialect.name == "sqlite":
        driver_connection = connection.connection.driver_connection

        if not driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN")

    # Isolate a competing insert so a duplicate-key failure does not
    # invalidate the caller's surrounding transaction.
    try:
        with session.begin_nested():
            record = save_detection(session, detection)
    except (DuplicateRecordError, IntegrityError):
        # Another session may have inserted this deterministic ID after
        # our initial lookup. Recover only if that exact record exists.
        existing = session.get(
            DetectionRecord,
            detection.detection_id,
        )

        if existing is not None:
            return existing, False

        # Do not hide unrelated integrity failures.
        raise

    return record, True


def get_detection(
    session: Session,
    detection_id: str,
) -> DetectionRecord | None:
    """Retrieve a detection by its unique ID."""

    return session.get(DetectionRecord, detection_id)


def _add_incident_audit_event(
    session: Session,
    *,
    incident_id: str,
    event_type: str,
    details: dict,
) -> None:
    """Queue a system audit event in the caller's transaction."""

    session.add(
        IncidentAuditEvent(
            incident_id=incident_id,
            event_type=event_type,
            actor_type="system",
            details=details,
        )
    )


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

    _add_incident_audit_event(
        session,
        incident_id=record.incident_id,
        event_type="incident_created",
        details={
            "severity": record.severity,
            "detection_ids": sorted(unique_detection_ids),
        },
    )
    session.flush()

    return record



def enrich_incident(
    session: Session,
    incident_id: str,
    detection_ids: list[str],
) -> IncidentRecord:
    """Attach new detections to an existing non-resolved incident."""

    statement = (
        select(IncidentRecord)
        .options(
            selectinload(IncidentRecord.detection_links)
            .selectinload(IncidentDetection.detection)
        )
        .where(IncidentRecord.incident_id == incident_id)
    )
    incident = session.scalars(statement).first()

    if incident is None:
        raise LookupError(f"Incident not found: {incident_id}")

    if incident.status == "resolved":
        raise IncidentResolvedError(
            f"Cannot enrich resolved incident: {incident_id}"
        )

    if not detection_ids:
        raise ValueError("At least one detection ID is required.")

    if len(set(detection_ids)) != len(detection_ids):
        raise ValueError("Enrichment request contains duplicate detection IDs.")

    linked_ids = {
        link.detection_id for link in incident.detection_links
    }
    new_ids = set(detection_ids) - linked_ids

    if not new_ids:
        return incident

    detection_records = session.scalars(
        select(DetectionRecord).where(
            DetectionRecord.detection_id.in_(new_ids)
        )
    ).all()

    records_by_id = {
        record.detection_id: record for record in detection_records
    }
    missing_ids = new_ids - records_by_id.keys()

    if missing_ids:
        raise MissingDetectionError(
            f"Incident enrichment references missing detections: "
            f"{sorted(missing_ids)}"
        )

    already_assigned = session.scalars(
        select(IncidentDetection).where(
            IncidentDetection.detection_id.in_(new_ids),
            IncidentDetection.incident_id != incident_id,
        )
    ).all()

    if already_assigned:
        assigned_ids = sorted({
            link.detection_id for link in already_assigned
        })
        raise DetectionAlreadyAssignedError(
            f"Detections already belong to another incident: {assigned_ids}"
        )

    candidate_source_ip = incident.source_ip
    candidate_username = incident.username

    for detection in detection_records:
        if incident.correlation_basis == "source_host":
            if (
                not incident.source_host
                or detection.source_host != incident.source_host
            ):
                raise IncidentCorrelationMismatchError(
                    "Detection source host does not match incident identity."
                )

            if detection.source_ip is not None:
                if (
                    candidate_source_ip is not None
                    and detection.source_ip != candidate_source_ip
                ):
                    raise IncidentCorrelationMismatchError(
                        "Detection source IP conflicts with incident identity."
                    )
                candidate_source_ip = detection.source_ip

            if detection.username is not None:
                if (
                    candidate_username is not None
                    and detection.username != candidate_username
                ):
                    raise IncidentCorrelationMismatchError(
                        "Detection username conflicts with incident identity."
                    )
                candidate_username = detection.username

        elif incident.correlation_basis == "source_ip_and_username":
            if (
                detection.source_host is not None
                or not incident.source_ip
                or not incident.username
                or detection.source_ip != incident.source_ip
                or detection.username != incident.username
            ):
                raise IncidentCorrelationMismatchError(
                    "Detection IP and username do not match incident identity."
                )

        else:
            raise IncidentCorrelationMismatchError(
                f"Unsupported incident correlation basis: "
                f"{incident.correlation_basis}"
            )

    previous_severity = incident.severity
    previous_source_ip = incident.source_ip
    previous_username = incident.username

    if incident.correlation_basis == "source_host":
        incident.source_ip = candidate_source_ip
        incident.username = candidate_username

    for detection in detection_records:
        incident.detection_links.append(
            IncidentDetection(detection=detection)
        )

    all_detections = [
        link.detection for link in incident.detection_links
    ]
    all_detections.sort(
        key=lambda item: (item.first_seen, item.detection_id)
    )

    severity_rank = {
        "info": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    incident.severity = max(
        (item.severity for item in all_detections),
        key=severity_rank.__getitem__,
    )
    incident.first_seen = min(
        item.first_seen for item in all_detections
    )
    incident.last_seen = max(
        item.last_seen for item in all_detections
    )
    incident.detection_ids = [
        item.detection_id for item in all_detections
    ]
    incident.rule_ids = sorted({
        item.rule_id for item in all_detections
    })
    incident.event_ids = sorted({
        event_id
        for item in all_detections
        for event_id in item.event_ids
    })

    session.flush()

    _add_incident_audit_event(
        session,
        incident_id=incident.incident_id,
        event_type="detection_added",
        details={"detection_ids": sorted(new_ids)},
    )

    if incident.severity != previous_severity:
        _add_incident_audit_event(
            session,
            incident_id=incident.incident_id,
            event_type="severity_changed",
            details={
                "previous_severity": previous_severity,
                "new_severity": incident.severity,
            },
        )

    identity_changes = {}
    if incident.source_ip != previous_source_ip:
        identity_changes["source_ip"] = {
            "previous": previous_source_ip,
            "new": incident.source_ip,
        }
    if incident.username != previous_username:
        identity_changes["username"] = {
            "previous": previous_username,
            "new": incident.username,
        }

    if identity_changes:
        _add_incident_audit_event(
            session,
            incident_id=incident.incident_id,
            event_type="identity_enriched",
            details={"changes": identity_changes},
        )

    session.flush()
    return incident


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
            .selectinload(DetectionRecord.event_links)
            .selectinload(DetectionEvent.event)
        )
        .where(IncidentRecord.incident_id == incident_id)
    )

    return session.scalars(statement).first()


def list_incident_audit_events(
    session: Session,
    incident_id: str,
) -> list[IncidentAuditEvent]:
    """Retrieve an incident's immutable audit history chronologically."""

    statement = (
        select(IncidentAuditEvent)
        .where(IncidentAuditEvent.incident_id == incident_id)
        .order_by(
            IncidentAuditEvent.occurred_at.asc(),
            IncidentAuditEvent.id.asc(),
        )
    )

    return list(session.scalars(statement).all())


def list_detections(
    session: Session,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
) -> list[DetectionRecord]:
    """Retrieve detections with pagination and optional severity filtering."""

    statement = select(DetectionRecord)

    if severity is not None:
        statement = statement.where(
            DetectionRecord.severity == severity
        )

    statement = (
        statement
        .order_by(DetectionRecord.first_seen.desc())
        .limit(limit)
        .offset(offset)
    )

    return list(session.scalars(statement).all())


def list_incidents(
    session: Session,
    limit: int = 50,
    offset: int = 0,
    severity: str | None = None,
    status: str | None = None,
) -> list[IncidentRecord]:
    """Retrieve incidents with pagination and optional filters."""

    statement = select(IncidentRecord)

    if severity is not None:
        statement = statement.where(
            IncidentRecord.severity == severity
        )

    if status is not None:
        statement = statement.where(
            IncidentRecord.status == status
        )

    statement = (
        statement
        .order_by(IncidentRecord.first_seen.desc())
        .limit(limit)
        .offset(offset)
    )

    return list(session.scalars(statement).all())



def get_incident_statistics(session: Session) -> dict[str, Any]:
    """Return system-wide incident counts grouped by severity and status."""

    severity_counts = {
        "info": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    status_counts = {
        "open": 0,
        "investigating": 0,
        "resolved": 0,
    }

    rows = session.execute(
        select(
            IncidentRecord.severity,
            IncidentRecord.status,
            func.count(),
        ).group_by(
            IncidentRecord.severity,
            IncidentRecord.status,
        )
    ).all()

    total = 0

    for severity, status, count in rows:
        severity_counts[severity] += count
        status_counts[status] += count
        total += count

    return {
        "total": total,
        "statuses": status_counts,
        "severity": severity_counts,
    }


def get_collector_checkpoint(
    session: Session,
    source_id: str,
) -> CollectorCheckpoint | None:
    """Retrieve the saved checkpoint for a collector source."""

    return session.get(CollectorCheckpoint, source_id)


def save_collector_checkpoint(
    session: Session,
    *,
    source_id: str,
    device_id: int,
    inode: int,
    byte_offset: int,
    content_fingerprint: str | None = None,
    expected_checkpoint: CheckpointSnapshot | None,
) -> CollectorCheckpoint:
    """Compare-and-swap a collector's saved file position."""

    if byte_offset < 0:
        raise ValueError("byte_offset cannot be negative")

    if expected_checkpoint is None:
        return _insert_checkpoint(
            session,
            CollectorCheckpoint(
                source_id=source_id,
                device_id=device_id,
                inode=inode,
                byte_offset=byte_offset,
                content_fingerprint=content_fingerprint,
            ),
        )

    if expected_checkpoint.source_id != source_id:
        raise ValueError("Checkpoint snapshot source_id does not match.")

    result = session.execute(
        update(CollectorCheckpoint)
        .where(*_checkpoint_snapshot_conditions(expected_checkpoint))
        .values(
            device_id=device_id,
            inode=inode,
            byte_offset=byte_offset,
            content_fingerprint=content_fingerprint,
            revision=CollectorCheckpoint.revision + 1,
        )
        .execution_options(synchronize_session=False)
    )

    if result.rowcount != 1:
        raise CheckpointConflictError(
            f"Checkpoint changed during collection: {source_id}"
        )

    session.flush()

    return session.scalar(
        select(CollectorCheckpoint)
        .where(CollectorCheckpoint.source_id == source_id)
        .execution_options(populate_existing=True)
    )


def save_journal_checkpoint(
    session: Session,
    *,
    source_id: str,
    journal_cursor: str | None,
    expected_checkpoint: CheckpointSnapshot | None,
) -> CollectorCheckpoint:
    """Compare-and-swap a systemd journal cursor checkpoint."""

    if not source_id.strip():
        raise ValueError("source_id cannot be empty")

    if expected_checkpoint is None:
        return _insert_checkpoint(
            session,
            CollectorCheckpoint(
                source_id=source_id,
                byte_offset=0,
                journal_cursor=journal_cursor,
            ),
        )

    if expected_checkpoint.source_id != source_id:
        raise ValueError("Checkpoint snapshot source_id does not match.")

    result = session.execute(
        update(CollectorCheckpoint)
        .where(*_checkpoint_snapshot_conditions(expected_checkpoint))
        .values(
            journal_cursor=journal_cursor,
            revision=CollectorCheckpoint.revision + 1,
        )
        .execution_options(synchronize_session=False)
    )

    if result.rowcount != 1:
        raise CheckpointConflictError(
            f"Checkpoint changed during collection: {source_id}"
        )

    session.flush()

    return session.scalar(
        select(CollectorCheckpoint)
        .where(CollectorCheckpoint.source_id == source_id)
        .execution_options(populate_existing=True)
    )


def save_generic_checkpoint(
    session: Session,
    *,
    source_id: str,
    checkpoint_data: dict[str, Any],
    expected_checkpoint: CheckpointSnapshot | None,
) -> CollectorCheckpoint:
    """Compare-and-swap non-secret state for an external collector.

    Store progress and connector metadata only. Authentication credentials,
    API tokens, private keys, and other secrets belong in a secret store.
    The supplied value must be a JSON-serializable object.
    """

    if not isinstance(source_id, str) or not source_id.strip():
        raise ValueError("source_id cannot be empty")

    if not isinstance(checkpoint_data, dict):
        raise ValueError("checkpoint_data must be a JSON object")

    try:
        serialized = json.dumps(
            checkpoint_data,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        validated_data = json.loads(serialized)
    except (TypeError, ValueError):
        raise ValueError(
            "checkpoint_data must contain only JSON-compatible values"
        ) from None

    if expected_checkpoint is None:
        return _insert_checkpoint(
            session,
            CollectorCheckpoint(
                source_id=source_id,
                byte_offset=0,
                checkpoint_data=validated_data,
            ),
        )

    if expected_checkpoint.source_id != source_id:
        raise ValueError("Checkpoint snapshot source_id does not match.")

    result = session.execute(
        update(CollectorCheckpoint)
        .where(*_checkpoint_snapshot_conditions(expected_checkpoint))
        .values(
            checkpoint_data=validated_data,
            revision=CollectorCheckpoint.revision + 1,
        )
        .execution_options(synchronize_session=False)
    )

    if result.rowcount != 1:
        raise CheckpointConflictError(
            f"Checkpoint changed during collection: {source_id}"
        )

    session.flush()

    return session.scalar(
        select(CollectorCheckpoint)
        .where(CollectorCheckpoint.source_id == source_id)
        .execution_options(populate_existing=True)
    )


class ConnectorNotFoundError(Exception):
    """Raised when a requested connector does not exist."""


def _validate_connector_name(name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")
    if name != name.strip():
        raise ValueError("name must not contain leading or trailing whitespace")
    if len(name) > 100:
        raise ValueError("name cannot exceed 100 characters")
    return name


def _validate_connector_type(connector_type: str) -> str:
    if not isinstance(connector_type, str) or not connector_type.strip():
        raise ValueError("connector_type must be a non-empty string")
    if connector_type != connector_type.strip():
        raise ValueError(
            "connector_type must not contain leading or trailing whitespace"
        )
    if len(connector_type) > 64:
        raise ValueError("connector_type cannot exceed 64 characters")
    return connector_type


def _validate_connector_configuration(
    configuration: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(configuration, dict):
        raise ValueError("configuration must be a JSON object")

    try:
        serialized = json.dumps(
            configuration,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        return json.loads(serialized)
    except (TypeError, ValueError):
        raise ValueError(
            "configuration must contain only JSON-compatible values"
        ) from None


def create_connector(
    session: Session,
    *,
    name: str,
    connector_type: str,
    configuration: dict[str, Any],
    created_by_user_id: str,
    enabled: bool = False,
) -> ConnectorRegistry:
    """Register a connector without starting its collection process.

    The caller owns the transaction and must commit or roll it back.
    Duplicate names are reported by the database uniqueness constraint.
    """

    name = _validate_connector_name(name)
    connector_type = _validate_connector_type(connector_type)
    configuration = _validate_connector_configuration(configuration)

    if not isinstance(created_by_user_id, str) or not created_by_user_id:
        raise ValueError("created_by_user_id must be a non-empty string")

    if not isinstance(enabled, bool):
        raise ValueError("enabled must be a boolean")

    record = ConnectorRegistry(
        name=name,
        connector_type=connector_type,
        configuration=configuration,
        created_by_user_id=created_by_user_id,
        enabled=enabled,
    )

    session.add(record)
    session.flush()
    return record


def get_connector(
    session: Session,
    connector_id: str,
) -> ConnectorRegistry | None:
    """Retrieve a registered connector by its ID."""

    return session.get(ConnectorRegistry, connector_id)


def list_connectors(
    session: Session,
    *,
    limit: int = 50,
    offset: int = 0,
) -> list[ConnectorRegistry]:
    """List registered connectors with stable pagination."""

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")

    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise ValueError("offset cannot be negative")

    statement = (
        select(ConnectorRegistry)
        .order_by(
            ConnectorRegistry.created_at.desc(),
            ConnectorRegistry.connector_id.asc(),
        )
        .limit(limit)
        .offset(offset)
    )

    return list(session.scalars(statement).all())


def update_connector(
    session: Session,
    connector_id: str,
    *,
    name: str | None = None,
    configuration: dict[str, Any] | None = None,
    enabled: bool | None = None,
) -> ConnectorRegistry:
    """Update mutable connector settings without starting or stopping it.

    Pass only fields that should change. The connector type and creator
    identity are immutable after registration.
    """

    record = get_connector(session, connector_id)

    if record is None:
        raise ConnectorNotFoundError(
            f"Connector not found: {connector_id}"
        )

    if name is not None:
        record.name = _validate_connector_name(name)

    if configuration is not None:
        record.configuration = _validate_connector_configuration(
            configuration
        )

    if enabled is not None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        record.enabled = enabled

    record.updated_at = utc_now()
    session.flush()
    return record
