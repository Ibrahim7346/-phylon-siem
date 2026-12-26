from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import (
    DetectionRecord,
    IncidentRecord,
    IncidentDetection,
    CollectorCheckpoint,
    EventRecord,
    IncidentAuditEvent,
)
from engine.database.repository import (
    DuplicateRecordError,
    MissingDetectionError,
    get_detection,
    get_incident,
    get_incident_statistics,
    list_detections,
    list_incidents,
    list_incident_audit_events,
    save_detection,
    save_event,
    save_detection_if_absent,
    save_incident,
    enrich_incident,
    IncidentResolvedError,
    DetectionAlreadyAssignedError,
    IncidentCorrelationMismatchError,
    get_collector_checkpoint,
    checkpoint_snapshot,
    CheckpointConflictError,
    save_collector_checkpoint,
    save_journal_checkpoint,
    save_generic_checkpoint,
    EventIntegrityError,
    verify_event_record_integrity,
)
from engine.models.detection import Detection
from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent
from engine.models.event import EventSeverity
from engine.models.incident import Incident


@pytest.fixture
def session():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @__import__("sqlalchemy").event.listens_for(
        test_engine, "connect"
    )
    def enable_foreign_keys(connection, record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(test_engine)

    with Session(test_engine) as test_session:
        yield test_session
        test_session.rollback()

    Base.metadata.drop_all(test_engine)
    test_engine.dispose()


def make_detection(**overrides):
    data = {
        "detection_id": str(uuid4()),
        "rule_id": "PHY-TEST-001",
        "title": "Test Security Detection",
        "description": "A test security detection.",
        "severity": EventSeverity.HIGH,
        "source_host": "workstation-01",
        "source_ip": "192.0.2.10",
        "username": "analyst",
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "event_count": 1,
        "event_ids": ["event-001"],
    }
    data.update(overrides)
    return Detection(**data)


def make_incident(detection_ids):
    now = datetime.now(timezone.utc)

    return Incident(
        incident_id=str(uuid4()),
        title="Test Security Incident",
        description="A test incident involving multiple detections.",
        severity=EventSeverity.HIGH,
        source_host="workstation-01",
        source_ip="192.0.2.10",
        username="analyst",
        correlation_basis="source_host",
        first_seen=now,
        last_seen=now,
        detection_ids=detection_ids,
        rule_ids=["PHY-TEST-001", "PHY-TEST-002"],
        event_ids=["event-001", "event-002"],
    )


def test_save_and_retrieve_detection(session):
    detection = make_detection()

    record = save_detection(session, detection)
    session.commit()

    retrieved = get_detection(session, detection.detection_id)

    assert retrieved is not None
    assert retrieved.detection_id == record.detection_id
    assert retrieved.rule_id == detection.rule_id
    assert retrieved.severity == "high"
    assert retrieved.event_ids == detection.event_ids
    assert retrieved.attributes == {}


def test_duplicate_detection_is_rejected(session):
    detection = make_detection()

    save_detection(session, detection)

    with pytest.raises(DuplicateRecordError):
        save_detection(session, detection)


def test_save_detection_if_absent_is_idempotent(session):
    detection = make_detection()

    first_record, first_created = save_detection_if_absent(
        session,
        detection,
    )
    second_record, second_created = save_detection_if_absent(
        session,
        detection,
    )

    assert first_created is True
    assert second_created is False
    assert first_record.detection_id == second_record.detection_id

    count = session.scalar(
        select(func.count()).select_from(DetectionRecord)
    )
    assert count == 1


def test_save_detection_if_absent_recovers_from_duplicate_conflict(
    session,
    monkeypatch,
):
    import engine.database.repository as repository

    detection = make_detection()
    original_record = save_detection(session, detection)
    session.commit()

    original_get = session.get
    first_lookup = True

    def simulate_competing_insert(entity, identity, *args, **kwargs):
        nonlocal first_lookup

        if entity is DetectionRecord and first_lookup:
            first_lookup = False
            return None

        return original_get(entity, identity, *args, **kwargs)

    monkeypatch.setattr(session, "get", simulate_competing_insert)

    record, created = repository.save_detection_if_absent(
        session,
        detection,
    )

    assert record.detection_id == original_record.detection_id
    assert created is False


def test_save_detection_if_absent_propagates_unrelated_integrity_error(
    session,
    monkeypatch,
):
    import engine.database.repository as repository

    def fail_with_integrity_error(*args, **kwargs):
        raise IntegrityError(
            "INSERT",
            {},
            Exception("simulated unrelated constraint violation"),
        )

    monkeypatch.setattr(
        repository,
        "save_detection",
        fail_with_integrity_error,
    )

    with pytest.raises(IntegrityError, match="simulated unrelated"):
        repository.save_detection_if_absent(
            session,
            make_detection(),
        )



def test_save_and_retrieve_incident_with_relationships(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    record = save_incident(session, incident)
    session.commit()

    retrieved = get_incident(session, incident.incident_id)

    assert retrieved is not None
    assert retrieved.incident_id == record.incident_id
    assert retrieved.status == "open"

    linked_ids = {
        link.detection.detection_id
        for link in retrieved.detection_links
    }

    assert linked_ids == {
        first.detection_id,
        second.detection_id,
    }


def test_incident_with_missing_detection_is_rejected(session):
    incident = make_incident([
        str(uuid4()),
        str(uuid4()),
    ])

    with pytest.raises(MissingDetectionError):
        save_incident(session, incident)


def test_duplicate_incident_is_rejected(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    save_incident(session, incident)

    with pytest.raises(DuplicateRecordError):
        save_incident(session, incident)


def test_duplicate_incident_detection_link_is_prevented(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    save_incident(session, incident)
    session.commit()

    link_count = session.scalar(
        select(func.count())
        .select_from(IncidentDetection)
    )

    assert link_count == 2


def test_duplicate_detection_ids_inside_incident_are_rejected(session):
    first = make_detection()
    second = make_detection()

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        first.detection_id,
    ])

    with pytest.raises(ValueError, match="duplicate detection IDs"):
        save_incident(session, incident)


def test_detection_is_removed_after_transaction_rollback(session):
    detection = make_detection()

    save_detection(session, detection)
    session.rollback()

    retrieved = get_detection(session, detection.detection_id)

    assert retrieved is None


def test_detection_survives_database_session_restart(tmp_path):
    database_path = tmp_path / "restart_test.db"

    test_engine = create_engine(
        f"sqlite:///{database_path}",
    )

    Base.metadata.create_all(test_engine)

    detection = make_detection()

    # First session: save and commit.
    with Session(test_engine) as first_session:
        save_detection(first_session, detection)
        first_session.commit()

    # Second session: retrieve the previously committed record.
    with Session(test_engine) as second_session:
        retrieved = get_detection(
            second_session,
            detection.detection_id,
        )

        assert retrieved is not None
        assert retrieved.detection_id == detection.detection_id
        assert retrieved.event_ids == detection.event_ids

    test_engine.dispose()


def test_detection_timestamps_remain_timezone_aware_after_retrieval(session):
    from datetime import timedelta

    offset = timezone(timedelta(hours=5, minutes=30))

    original_first_seen = datetime(
        2026, 11, 1, 10, 30, 15, 123456, tzinfo=offset
    )
    original_last_seen = datetime(
        2026, 11, 1, 10, 35, 15, 654321, tzinfo=offset
    )

    detection = make_detection(
        first_seen=original_first_seen,
        last_seen=original_last_seen,
    )

    save_detection(session, detection)
    session.commit()

    retrieved = get_detection(session, detection.detection_id)

    assert retrieved is not None
    assert retrieved.first_seen.tzinfo is not None
    assert retrieved.last_seen.tzinfo is not None

    assert retrieved.first_seen.utcoffset().total_seconds() == 0
    assert retrieved.last_seen.utcoffset().total_seconds() == 0

    assert retrieved.first_seen == original_first_seen
    assert retrieved.last_seen == original_last_seen


def test_incident_and_relationships_are_removed_after_rollback(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)
    session.commit()

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    save_incident(session, incident)

    session.rollback()

    retrieved_incident = get_incident(
        session,
        incident.incident_id,
    )

    link_count = session.scalar(
        select(func.count())
        .select_from(IncidentDetection)
        .where(
            IncidentDetection.incident_id == incident.incident_id
        )
    )

    assert retrieved_incident is None
    assert link_count == 0

    # The previously committed detections must still exist.
    assert get_detection(session, first.detection_id) is not None
    assert get_detection(session, second.detection_id) is not None


def test_incident_with_inconsistent_rule_ids_is_rejected(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    incident.rule_ids = ["PHY-TEST-001", "PHY-UNRELATED-999"]

    from engine.database.repository import InconsistentIncidentEvidenceError

    with pytest.raises(InconsistentIncidentEvidenceError, match="rule IDs"):
        save_incident(session, incident)


def test_incident_with_inconsistent_event_ids_is_rejected(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    incident.event_ids = ["event-001", "unrelated-event"]

    from engine.database.repository import InconsistentIncidentEvidenceError

    with pytest.raises(InconsistentIncidentEvidenceError, match="event IDs"):
        save_incident(session, incident)


def test_correlated_incident_can_be_persisted_and_retrieved(session):
    from engine.correlation.engine import correlate_detections

    first = make_detection(
        rule_id="PHY-AUTH-001",
        event_ids=["auth-event-001"],
    )

    second = make_detection(
        rule_id="PHY-PROC-001",
        event_ids=["process-event-001"],
    )

    # Persist the original detections.
    save_detection(session, first)
    save_detection(session, second)
    session.commit()

    # Run the actual correlation engine.
    incidents = correlate_detections([first, second])

    assert len(incidents) == 1

    incident = incidents[0]

    # Persist the incident generated by the correlation engine.
    save_incident(session, incident)
    session.commit()

    # Retrieve the incident and its linked detections.
    retrieved = get_incident(session, incident.incident_id)

    assert retrieved is not None
    assert retrieved.rule_ids == incident.rule_ids
    assert retrieved.event_ids == incident.event_ids

    linked_detection_ids = {
        link.detection.detection_id
        for link in retrieved.detection_links
    }

    assert linked_detection_ids == {
        first.detection_id,
        second.detection_id,
    }


def test_database_rejects_invalid_detection_severity(session):
    now = datetime.now(timezone.utc)
    record = DetectionRecord(
        detection_id=str(uuid4()),
        rule_id="PHY-TEST-001",
        title="Invalid Severity Test",
        description="Testing severity enforcement.",
        severity="emergency",
        first_seen=now,
        last_seen=now,
        event_count=1,
        event_ids=["event-001"],
        attributes={},
    )
    session.add(record)
    with pytest.raises(IntegrityError):
        session.flush()


def test_database_rejects_detection_with_invalid_timestamp_order(session):
    from datetime import timedelta

    now = datetime.now(timezone.utc)
    record = DetectionRecord(
        detection_id=str(uuid4()),
        rule_id="PHY-TEST-001",
        title="Invalid Timestamp Test",
        description="Testing timestamp enforcement.",
        severity="high",
        first_seen=now,
        last_seen=now - timedelta(seconds=1),
        event_count=1,
        event_ids=["event-001"],
        attributes={},
    )
    session.add(record)
    with pytest.raises(IntegrityError):
        session.flush()


def test_database_rejects_invalid_incident_severity(session):
    now = datetime.now(timezone.utc)
    record = IncidentRecord(
        incident_id=str(uuid4()),
        title="Invalid Severity Incident",
        description="Testing severity enforcement.",
        severity="emergency",
        correlation_basis="source_host",
        first_seen=now,
        last_seen=now,
        detection_ids=["detection-001", "detection-002"],
        rule_ids=["PHY-TEST-001", "PHY-TEST-002"],
        event_ids=["event-001"],
    )
    session.add(record)
    with pytest.raises(IntegrityError):
        session.flush()


def test_database_rejects_incident_with_invalid_timestamp_order(session):
    from datetime import timedelta

    now = datetime.now(timezone.utc)
    record = IncidentRecord(
        incident_id=str(uuid4()),
        title="Invalid Timestamp Incident",
        description="Testing timestamp enforcement.",
        severity="high",
        correlation_basis="source_host",
        first_seen=now,
        last_seen=now - timedelta(seconds=1),
        detection_ids=["detection-001", "detection-002"],
        rule_ids=["PHY-TEST-001", "PHY-TEST-002"],
        event_ids=["event-001"],
    )
    session.add(record)
    with pytest.raises(IntegrityError):
        session.flush()

def test_list_detections_orders_newest_first_and_paginates(session):
    now = datetime.now(timezone.utc)
    detections = [
        make_detection(
            first_seen=now.replace(microsecond=value),
            last_seen=now.replace(microsecond=value),
        )
        for value in (100, 200, 300)
    ]

    for detection in detections:
        save_detection(session, detection)
    session.commit()

    first_page = list_detections(session, limit=2, offset=0)
    second_page = list_detections(session, limit=2, offset=2)

    assert [item.detection_id for item in first_page] == [
        detections[2].detection_id,
        detections[1].detection_id,
    ]
    assert [item.detection_id for item in second_page] == [
        detections[0].detection_id,
    ]


def test_list_detections_filters_by_severity(session):
    high = make_detection(severity=EventSeverity.HIGH)
    low = make_detection(severity=EventSeverity.LOW)

    save_detection(session, high)
    save_detection(session, low)
    session.commit()

    results = list_detections(session, severity="low")

    assert len(results) == 1
    assert results[0].detection_id == low.detection_id


def test_list_incidents_filters_and_paginates(session):
    now = datetime.now(timezone.utc)
    incidents = []

    for index, (severity, status) in enumerate([
        (EventSeverity.HIGH, "open"),
        (EventSeverity.LOW, "open"),
        (EventSeverity.HIGH, "resolved"),
    ]):
        first = make_detection(
            rule_id=f"PHY-TEST-{index}-A",
            event_ids=[f"event-{index}-A"],
        )
        second = make_detection(
            rule_id=f"PHY-TEST-{index}-B",
            event_ids=[f"event-{index}-B"],
        )

        save_detection(session, first)
        save_detection(session, second)

        incident = make_incident([
            first.detection_id,
            second.detection_id,
        ])
        incident.severity = severity
        incident.rule_ids = [first.rule_id, second.rule_id]
        incident.event_ids = first.event_ids + second.event_ids
        incident.first_seen = now.replace(microsecond=index * 100)
        incident.last_seen = incident.first_seen

        record = save_incident(session, incident)
        record.status = status
        incidents.append(incident)

    session.commit()

    high_results = list_incidents(session, severity="high")
    resolved_results = list_incidents(session, status="resolved")
    first_page = list_incidents(session, limit=2, offset=0)
    second_page = list_incidents(session, limit=2, offset=2)

    assert {item.incident_id for item in high_results} == {
        incidents[0].incident_id,
        incidents[2].incident_id,
    }
    assert [item.incident_id for item in resolved_results] == [
        incidents[2].incident_id,
    ]
    assert [item.incident_id for item in first_page] == [
        incidents[2].incident_id,
        incidents[1].incident_id,
    ]
    assert [item.incident_id for item in second_page] == [
        incidents[0].incident_id,
    ]



def test_get_incident_statistics_counts_all_severities_and_statuses(session):
    combinations = [
        (EventSeverity.CRITICAL, "open"),
        (EventSeverity.HIGH, "investigating"),
        (EventSeverity.MEDIUM, "resolved"),
        (EventSeverity.LOW, "open"),
        (EventSeverity.INFO, "resolved"),
    ]

    for index, (severity, status) in enumerate(combinations):
        first = make_detection(
            rule_id=f"PHY-STATS-{index}-A",
            event_ids=[f"stats-event-{index}-A"],
        )
        second = make_detection(
            rule_id=f"PHY-STATS-{index}-B",
            event_ids=[f"stats-event-{index}-B"],
        )

        save_detection(session, first)
        save_detection(session, second)

        incident = make_incident([
            first.detection_id,
            second.detection_id,
        ])
        incident.severity = severity
        incident.rule_ids = [first.rule_id, second.rule_id]
        incident.event_ids = first.event_ids + second.event_ids

        record = save_incident(session, incident)
        record.status = status

    session.commit()

    statistics = get_incident_statistics(session)

    assert statistics == {
        "total": 5,
        "statuses": {
            "open": 2,
            "investigating": 1,
            "resolved": 2,
        },
        "severity": {
            "info": 1,
            "low": 1,
            "medium": 1,
            "high": 1,
            "critical": 1,
        },
    }



def test_save_collector_checkpoint(session):
    checkpoint = save_collector_checkpoint(
        session,
        source_id="linux-auth:/var/log/auth.log",
        device_id=123,
        inode=456,
        byte_offset=1024,
        content_fingerprint="a" * 64,
        expected_checkpoint=None,
    )

    assert checkpoint.source_id == "linux-auth:/var/log/auth.log"
    assert checkpoint.device_id == 123
    assert checkpoint.inode == 456
    assert checkpoint.byte_offset == 1024
    assert checkpoint.content_fingerprint == "a" * 64


def test_get_collector_checkpoint(session):
    save_collector_checkpoint(
        session,
        source_id="linux-auth:/var/log/auth.log",
        device_id=123,
        inode=456,
        byte_offset=1024,
        content_fingerprint="b" * 64,
        expected_checkpoint=None,
    )

    checkpoint = get_collector_checkpoint(
        session,
        "linux-auth:/var/log/auth.log",
    )

    assert checkpoint is not None
    assert checkpoint.byte_offset == 1024
    assert checkpoint.content_fingerprint == "b" * 64


def test_save_collector_checkpoint_updates_existing_record(session):
    source_id = "linux-auth:/var/log/auth.log"

    initial = save_collector_checkpoint(
        session,
        source_id=source_id,
        device_id=123,
        inode=456,
        byte_offset=1024,
        content_fingerprint="c" * 64,
        expected_checkpoint=None,
    )

    checkpoint = save_collector_checkpoint(
        session,
        source_id=source_id,
        device_id=123,
        inode=456,
        byte_offset=2048,
        content_fingerprint="d" * 64,
        expected_checkpoint=checkpoint_snapshot(initial),
    )

    assert checkpoint.byte_offset == 2048
    assert checkpoint.content_fingerprint == "d" * 64
    assert session.query(CollectorCheckpoint).count() == 1


def test_stale_file_checkpoint_snapshot_is_rejected(session):
    source_id = "linux-auth:/var/log/auth.log"

    initial = save_collector_checkpoint(
        session,
        source_id=source_id,
        device_id=123,
        inode=456,
        byte_offset=1024,
        content_fingerprint="e" * 64,
        expected_checkpoint=None,
    )
    stale_snapshot = checkpoint_snapshot(initial)

    save_collector_checkpoint(
        session,
        source_id=source_id,
        device_id=123,
        inode=456,
        byte_offset=2048,
        content_fingerprint="f" * 64,
        expected_checkpoint=stale_snapshot,
    )

    with pytest.raises(CheckpointConflictError):
        save_collector_checkpoint(
            session,
            source_id=source_id,
            device_id=123,
            inode=456,
            byte_offset=1536,
            content_fingerprint="e" * 64,
            expected_checkpoint=stale_snapshot,
        )

    current = get_collector_checkpoint(session, source_id)
    assert current.byte_offset == 2048
    assert current.content_fingerprint == "f" * 64


def test_stale_journal_checkpoint_snapshot_is_rejected(session):
    source_id = "linux-systemd-journal:test-host"

    initial = save_journal_checkpoint(
        session,
        source_id=source_id,
        journal_cursor="cursor-1",
        expected_checkpoint=None,
    )
    stale_snapshot = checkpoint_snapshot(initial)

    save_journal_checkpoint(
        session,
        source_id=source_id,
        journal_cursor="cursor-2",
        expected_checkpoint=stale_snapshot,
    )

    with pytest.raises(CheckpointConflictError):
        save_journal_checkpoint(
            session,
            source_id=source_id,
            journal_cursor="stale-cursor",
            expected_checkpoint=stale_snapshot,
        )

    current = get_collector_checkpoint(session, source_id)
    assert current.journal_cursor == "cursor-2"


def test_save_collector_checkpoint_rejects_negative_offset(session):
    with pytest.raises(ValueError, match="byte_offset"):
        save_collector_checkpoint(
            session,
            source_id="linux-auth:/var/log/auth.log",
            device_id=123,
            inode=456,
            byte_offset=-1,
            expected_checkpoint=None,
        )


def test_enrich_incident_updates_evidence_and_preserves_status(session):
    from datetime import timedelta

    now = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    first = make_detection(
        first_seen=now,
        last_seen=now + timedelta(seconds=10),
    )
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
        first_seen=now + timedelta(seconds=20),
        last_seen=now + timedelta(seconds=30),
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    incident.first_seen = now
    incident.last_seen = now + timedelta(seconds=30)

    record = save_incident(session, incident)
    record.status = "investigating"
    session.commit()

    third = make_detection(
        rule_id="PHY-TEST-001",
        severity=EventSeverity.CRITICAL,
        event_ids=["event-003"],
        first_seen=now - timedelta(seconds=20),
        last_seen=now + timedelta(seconds=60),
    )
    save_detection(session, third)
    session.commit()

    enriched = enrich_incident(
        session,
        incident.incident_id,
        [third.detection_id],
    )

    assert enriched.status == "investigating"
    assert enriched.severity == "critical"
    assert enriched.first_seen == now - timedelta(seconds=20)
    assert enriched.last_seen == now + timedelta(seconds=60)

    assert set(enriched.detection_ids) == {
        first.detection_id,
        second.detection_id,
        third.detection_id,
    }
    assert set(enriched.rule_ids) == {
        "PHY-TEST-001",
        "PHY-TEST-002",
    }
    assert set(enriched.event_ids) == {
        "event-001",
        "event-002",
        "event-003",
    }

    assert enriched.incident_id == incident.incident_id
    assert enriched.title == incident.title
    assert enriched.description == incident.description


def test_enrich_incident_is_idempotent_for_existing_detection(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, incident)
    session.commit()

    enriched = enrich_incident(
        session,
        incident.incident_id,
        [first.detection_id],
    )

    assert len(enriched.detection_links) == 2
    assert len(enriched.detection_ids) == 2


def test_resolved_incident_cannot_be_enriched(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    third = make_detection(event_ids=["event-003"])

    for detection in (first, second, third):
        save_detection(session, detection)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    record = save_incident(session, incident)
    record.status = "resolved"
    session.commit()

    with pytest.raises(IncidentResolvedError):
        enrich_incident(
            session,
            incident.incident_id,
            [third.detection_id],
        )

    assert len(get_incident(
        session,
        incident.incident_id,
    ).detection_links) == 2


def test_enrichment_rejects_conflicting_source_host(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    third = make_detection(
        source_host="different-workstation",
        event_ids=["event-003"],
    )

    for detection in (first, second, third):
        save_detection(session, detection)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, incident)
    session.commit()

    with pytest.raises(IncidentCorrelationMismatchError):
        enrich_incident(
            session,
            incident.incident_id,
            [third.detection_id],
        )


def test_enrichment_rejects_conflicting_source_ip(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    third = make_detection(
        source_ip="198.51.100.20",
        event_ids=["event-003"],
    )

    for detection in (first, second, third):
        save_detection(session, detection)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, incident)
    session.commit()

    with pytest.raises(IncidentCorrelationMismatchError):
        enrich_incident(
            session,
            incident.incident_id,
            [third.detection_id],
        )


def test_enrichment_rejects_detection_assigned_to_another_incident(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    third = make_detection(
        rule_id="PHY-TEST-003",
        event_ids=["event-003"],
    )
    fourth = make_detection(
        rule_id="PHY-TEST-004",
        event_ids=["event-004"],
    )

    for detection in (first, second, third, fourth):
        save_detection(session, detection)

    original_incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, original_incident)

    other_incident = make_incident([
        third.detection_id,
        fourth.detection_id,
    ])
    other_incident.rule_ids = [
        third.rule_id,
        fourth.rule_id,
    ]
    other_incident.event_ids = [
        "event-003",
        "event-004",
    ]
    save_incident(session, other_incident)
    session.commit()

    with pytest.raises(DetectionAlreadyAssignedError):
        enrich_incident(
            session,
            original_incident.incident_id,
            [third.detection_id],
        )


def test_enrichment_rolls_back_relationship_and_evidence_changes(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    third = make_detection(event_ids=["event-003"])

    for detection in (first, second, third):
        save_detection(session, detection)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, incident)
    session.commit()

    original_ids = set(incident.detection_ids)

    enrich_incident(
        session,
        incident.incident_id,
        [third.detection_id],
    )

    session.rollback()

    retrieved = get_incident(
        session,
        incident.incident_id,
    )

    assert retrieved is not None
    assert set(retrieved.detection_ids) == original_ids
    assert len(retrieved.detection_links) == 2

    link_count = session.scalar(
        select(func.count())
        .select_from(IncidentDetection)
        .where(
            IncidentDetection.incident_id == incident.incident_id
        )
    )
    assert link_count == 2

    from engine.database.models import IncidentAuditEvent

    audit_events = session.scalars(
        select(IncidentAuditEvent).where(
            IncidentAuditEvent.incident_id == incident.incident_id
        )
    ).all()

    assert len(audit_events) == 1
    assert audit_events[0].event_type == "incident_created"


def test_enrichment_fills_unknown_host_identity_fields(session):
    first = make_detection(source_ip=None, username=None)
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
        source_ip=None,
        username=None,
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    incident.source_ip = None
    incident.username = None
    save_incident(session, incident)
    session.commit()

    third = make_detection(
        rule_id="PHY-TEST-003",
        event_ids=["event-003"],
        source_ip="192.168.1.10",
        username="opeyemi",
    )
    save_detection(session, third)
    session.commit()

    enriched = enrich_incident(
        session,
        incident.incident_id,
        [third.detection_id],
    )

    assert enriched.source_ip == "192.168.1.10"
    assert enriched.username == "opeyemi"


def test_enrichment_rejects_ip_conflict_after_identity_is_established(
    session,
):
    first = make_detection(source_ip=None)
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
        source_ip=None,
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    incident.source_ip = None
    save_incident(session, incident)
    session.commit()

    establishing = make_detection(
        rule_id="PHY-TEST-003",
        event_ids=["event-003"],
        source_ip="192.168.1.10",
    )
    conflicting = make_detection(
        rule_id="PHY-TEST-004",
        event_ids=["event-004"],
        source_ip="192.168.1.20",
    )

    save_detection(session, establishing)
    save_detection(session, conflicting)
    session.commit()

    enrich_incident(
        session,
        incident.incident_id,
        [establishing.detection_id],
    )
    session.commit()

    with pytest.raises(IncidentCorrelationMismatchError):
        enrich_incident(
            session,
            incident.incident_id,
            [conflicting.detection_id],
        )

    persisted = get_incident(session, incident.incident_id)
    assert persisted.source_ip == "192.168.1.10"
    assert conflicting.detection_id not in persisted.detection_ids


def test_enrichment_rejects_username_conflict_after_identity_is_established(
    session,
):
    first = make_detection(username=None)
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
        username=None,
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    incident.username = None
    save_incident(session, incident)
    session.commit()

    establishing = make_detection(
        rule_id="PHY-TEST-003",
        event_ids=["event-003"],
        username="alice",
    )
    conflicting = make_detection(
        rule_id="PHY-TEST-004",
        event_ids=["event-004"],
        username="bob",
    )

    save_detection(session, establishing)
    save_detection(session, conflicting)
    session.commit()

    enrich_incident(
        session,
        incident.incident_id,
        [establishing.detection_id],
    )
    session.commit()

    with pytest.raises(IncidentCorrelationMismatchError):
        enrich_incident(
            session,
            incident.incident_id,
            [conflicting.detection_id],
        )

    persisted = get_incident(session, incident.incident_id)
    assert persisted.username == "alice"
    assert conflicting.detection_id not in persisted.detection_ids


def make_collected_event(
    *,
    event_id="raw-event-001",
    source_id="linux-auth:/var/log/auth.log",
    source_record_id="device-inode:123:456",
    raw_payload="Nov 25 sshd: Failed password\n",
):
    security_event = SecurityEvent(
        event_id=event_id,
        timestamp=datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc),
        source_host="workstation-01",
        source_type="linux_auth",
        event_category="authentication",
        event_action="login_failed",
    )

    return CollectedEvent.from_source(
        security_event=security_event,
        raw_payload=raw_payload,
        raw_payload_format="syslog",
        source_id=source_id,
        source_record_id=source_record_id,
    )


def test_save_event_persists_raw_and_normalized_payload(session):
    collected = make_collected_event()

    record, created = save_event(session, collected)
    session.commit()

    retrieved = session.get(EventRecord, collected.security_event.event_id)

    assert created is True
    assert retrieved is not None
    assert retrieved.source_id == collected.source_id
    assert retrieved.source_record_id == collected.source_record_id
    assert retrieved.raw_payload == collected.raw_payload
    assert retrieved.raw_payload_format == "syslog"
    assert retrieved.content_hash == collected.content_hash
    assert retrieved.source_type == "linux_auth"
    assert retrieved.normalized_payload["event_id"] == "raw-event-001"
    assert retrieved.normalized_payload["event_action"] == "login_failed"
    assert retrieved.schema_version == "1.0"


def test_save_event_is_idempotent_for_same_source_record(session):
    original = make_collected_event()
    first_record, first_created = save_event(session, original)

    retry = make_collected_event(
        event_id="different-event-id",
        raw_payload="Changed payload on retry\n",
    )
    second_record, second_created = save_event(session, retry)

    assert first_created is True
    assert second_created is False
    assert second_record.event_id == first_record.event_id
    assert second_record.raw_payload == original.raw_payload

    count = session.scalar(
        select(func.count()).select_from(EventRecord)
    )
    assert count == 1



def test_save_event_rejects_corrupted_existing_duplicate(session):
    original = make_collected_event()
    record, created = save_event(session, original)
    assert created is True

    record.normalized_payload = {
        **record.normalized_payload,
        "event_action": "tampered_action",
    }

    retry = make_collected_event(
        event_id="different-event-id",
        raw_payload="Changed payload on retry\\n",
    )

    with pytest.raises(EventIntegrityError):
        save_event(session, retry)


def test_save_event_rejects_event_id_reused_by_different_source_record(
    session,
):
    original = make_collected_event()
    save_event(session, original)

    conflicting = make_collected_event(
        source_record_id="device-inode:123:789",
    )

    with pytest.raises(DuplicateRecordError):
        save_event(session, conflicting)

    count = session.scalar(
        select(func.count()).select_from(EventRecord)
    )
    assert count == 1

def test_save_and_retrieve_detection_with_deterministic_id(session):
    detection_id = "det-" + ("a" * 64)
    detection = make_detection(detection_id=detection_id)

    record = save_detection(session, detection)
    session.commit()

    retrieved = get_detection(session, detection_id)

    assert record.detection_id == detection_id
    assert retrieved is not None
    assert retrieved.detection_id == detection_id
    assert len(retrieved.detection_id) == 68

    from engine.database.models import DetectionEvent

    assert DetectionRecord.__table__.c.detection_id.type.length == 68
    assert IncidentDetection.__table__.c.detection_id.type.length == 68
    assert DetectionEvent.__table__.c.detection_id.type.length == 68


def test_save_incident_records_creation_audit_event(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    save_incident(session, incident)
    session.flush()

    from engine.database.models import IncidentAuditEvent

    audit_events = session.scalars(
        select(IncidentAuditEvent).where(
            IncidentAuditEvent.incident_id == incident.incident_id
        )
    ).all()

    assert len(audit_events) == 1
    assert audit_events[0].event_type == "incident_created"
    assert audit_events[0].actor_type == "system"
    assert audit_events[0].details["severity"] == "high"
    assert set(audit_events[0].details["detection_ids"]) == {
        first.detection_id,
        second.detection_id,
    }


def test_enrichment_records_detection_severity_and_identity_changes(session):
    first = make_detection(source_ip=None, username=None)
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
        source_ip=None,
        username=None,
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    incident.source_ip = None
    incident.username = None

    save_incident(session, incident)
    session.commit()

    third = make_detection(
        rule_id="PHY-TEST-003",
        severity=EventSeverity.CRITICAL,
        event_ids=["event-003"],
        source_ip="192.168.1.10",
        username="opeyemi",
    )
    save_detection(session, third)
    session.commit()

    enrich_incident(
        session,
        incident.incident_id,
        [third.detection_id],
    )

    from engine.database.models import IncidentAuditEvent

    audit_events = session.scalars(
        select(IncidentAuditEvent).where(
            IncidentAuditEvent.incident_id == incident.incident_id
        )
    ).all()

    events_by_type = {
        item.event_type: item for item in audit_events
    }

    assert len(audit_events) == 4
    assert set(events_by_type) == {
        "incident_created",
        "detection_added",
        "severity_changed",
        "identity_enriched",
    }

    assert events_by_type["detection_added"].details == {
        "detection_ids": [third.detection_id],
    }

    assert events_by_type["severity_changed"].details == {
        "previous_severity": "high",
        "new_severity": "critical",
    }

    assert events_by_type["identity_enriched"].details == {
        "changes": {
            "source_ip": {
                "previous": None,
                "new": "192.168.1.10",
            },
            "username": {
                "previous": None,
                "new": "opeyemi",
            },
        }
    }


def test_repeated_enrichment_does_not_create_duplicate_audit_events(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )

    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])

    save_incident(session, incident)
    session.commit()

    from engine.database.models import IncidentAuditEvent

    enrich_incident(
        session,
        incident.incident_id,
        [first.detection_id],
    )

    audit_count = session.scalar(
        select(func.count()).select_from(IncidentAuditEvent).where(
            IncidentAuditEvent.incident_id == incident.incident_id
        )
    )

    assert audit_count == 1


def test_list_incident_audit_events_returns_deterministic_chronological_order(session):
    first = make_detection()
    second = make_detection(
        rule_id="PHY-TEST-002",
        event_ids=["event-002"],
    )
    save_detection(session, first)
    save_detection(session, second)

    incident = make_incident([
        first.detection_id,
        second.detection_id,
    ])
    save_incident(session, incident)
    session.flush()

    timestamp = datetime(2020, 1, 1, tzinfo=timezone.utc)
    later_timestamp = datetime(2020, 1, 2, tzinfo=timezone.utc)

    first_tied = IncidentAuditEvent(
        incident_id=incident.incident_id,
        event_type="detection_added",
        actor_type="system",
        occurred_at=timestamp,
        details={},
    )
    second_tied = IncidentAuditEvent(
        incident_id=incident.incident_id,
        event_type="severity_changed",
        actor_type="system",
        occurred_at=timestamp,
        details={},
    )
    earlier = IncidentAuditEvent(
        incident_id=incident.incident_id,
        event_type="identity_enriched",
        actor_type="system",
        occurred_at=later_timestamp,
        details={},
    )

    session.add_all([first_tied, second_tied, earlier])
    session.flush()

    events = list_incident_audit_events(
        session,
        incident.incident_id,
    )

    assert [event.id for event in events[:2]] == sorted([
        first_tied.id,
        second_tied.id,
    ])
    assert events[2].id == earlier.id
    assert events[-1].event_type == "incident_created"


def test_list_incident_audit_events_returns_empty_list_for_unknown_incident(session):
    events = list_incident_audit_events(
        session,
        "incident-that-does-not-exist",
    )

    assert events == []


def test_save_event_rejects_hash_mismatch_even_if_model_validation_is_bypassed(
    session,
):
    collected = make_collected_event()
    corrupted = collected.model_copy(
        update={"content_hash": "0" * 64}
    )

    with pytest.raises(ValueError, match="content_hash"):
        save_event(session, corrupted)

    count = session.scalar(
        select(func.count()).select_from(EventRecord)
    )
    assert count == 0


def test_saved_event_passes_full_record_integrity_verification(session):
    collected = make_collected_event()

    record, created = save_event(session, collected)

    assert created is True
    assert record.record_integrity_hash is not None
    assert len(record.record_integrity_hash) == 64

    verify_event_record_integrity(record)


@pytest.mark.parametrize(
    ("field_name", "tampered_value"),
    [
        ("source_id", "tampered-source"),
        ("source_record_id", "tampered-record-id"),
        ("source_type", "tampered-source-type"),
        ("raw_payload_format", "tampered-format"),
        ("schema_version", "9.9"),
        ("normalized_payload", {"event_id": "tampered-event"}),
    ],
)
def test_event_integrity_verification_detects_record_field_tampering(
    session,
    field_name,
    tampered_value,
):
    record, _ = save_event(session, make_collected_event())

    setattr(record, field_name, tampered_value)

    with pytest.raises(EventIntegrityError):
        verify_event_record_integrity(record)


def test_event_integrity_verification_detects_timestamp_tampering(session):
    from datetime import timedelta

    record, _ = save_event(session, make_collected_event())
    record.event_timestamp += timedelta(seconds=1)

    with pytest.raises(EventIntegrityError):
        verify_event_record_integrity(record)


def test_event_integrity_verification_rejects_missing_record_hash(session):
    record, _ = save_event(session, make_collected_event())
    record.record_integrity_hash = None

    with pytest.raises(EventIntegrityError):
        verify_event_record_integrity(record)


def test_generic_checkpoint_create_and_update(session):
    source_id = "external:wazuh:manager-01"

    initial = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"last_alert_id": "alert-100", "page": 4},
        expected_checkpoint=None,
    )

    assert initial.checkpoint_data == {
        "last_alert_id": "alert-100",
        "page": 4,
    }
    assert initial.revision == 0
    assert initial.byte_offset == 0
    assert initial.journal_cursor is None

    updated = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"last_alert_id": "alert-120", "page": 5},
        expected_checkpoint=checkpoint_snapshot(initial),
    )

    assert updated.checkpoint_data == {
        "last_alert_id": "alert-120",
        "page": 5,
    }
    assert updated.revision == 1


def test_checkpoint_snapshot_returns_defensive_checkpoint_data(session):
    initial = save_generic_checkpoint(
        session,
        source_id="external:snapshot:immutability",
        checkpoint_data={
            "cursor": "original",
            "nested": {"page": 4},
        },
        expected_checkpoint=None,
    )
    snapshot = checkpoint_snapshot(initial)

    returned_state = snapshot.checkpoint_data
    returned_state["cursor"] = "modified"
    returned_state["nested"]["page"] = 99
    returned_state["added"] = True

    assert snapshot.checkpoint_data == {
        "cursor": "original",
        "nested": {"page": 4},
    }


def test_generic_checkpoint_rejects_stale_snapshot(session):
    source_id = "external:wazuh:manager-02"

    initial = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"cursor": "first"},
        expected_checkpoint=None,
    )
    stale_snapshot = checkpoint_snapshot(initial)

    save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"cursor": "second"},
        expected_checkpoint=stale_snapshot,
    )

    with pytest.raises(CheckpointConflictError):
        save_generic_checkpoint(
            session,
            source_id=source_id,
            checkpoint_data={"cursor": "stale"},
            expected_checkpoint=stale_snapshot,
        )

    current = get_collector_checkpoint(session, source_id)
    assert current.checkpoint_data == {"cursor": "second"}
    assert current.revision == 1


def test_checkpoint_revision_prevents_aba_stale_update(session):
    source_id = "external:revision:aba"

    initial = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"cursor": "A"},
        expected_checkpoint=None,
    )
    stale_snapshot = checkpoint_snapshot(initial)

    second = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"cursor": "B"},
        expected_checkpoint=checkpoint_snapshot(initial),
    )
    third = save_generic_checkpoint(
        session,
        source_id=source_id,
        checkpoint_data={"cursor": "A"},
        expected_checkpoint=checkpoint_snapshot(second),
    )

    assert third.checkpoint_data == {"cursor": "A"}
    assert third.revision == 2

    with pytest.raises(CheckpointConflictError):
        save_generic_checkpoint(
            session,
            source_id=source_id,
            checkpoint_data={"cursor": "stale"},
            expected_checkpoint=stale_snapshot,
        )


@pytest.mark.parametrize(
    "invalid_state",
    [
        [],
        "cursor",
        None,
        {"value": object()},
        {"value": float("nan")},
    ],
)
def test_generic_checkpoint_rejects_invalid_state(session, invalid_state):
    with pytest.raises(ValueError, match="checkpoint_data"):
        save_generic_checkpoint(
            session,
            source_id="external:invalid-state",
            checkpoint_data=invalid_state,
            expected_checkpoint=None,
        )


def test_file_and_journal_checkpoint_updates_increment_revision(session):
    file_source = "linux-auth:/var/log/auth.log"
    initial_file = save_collector_checkpoint(
        session,
        source_id=file_source,
        device_id=1,
        inode=2,
        byte_offset=10,
        expected_checkpoint=None,
    )

    updated_file = save_collector_checkpoint(
        session,
        source_id=file_source,
        device_id=1,
        inode=2,
        byte_offset=20,
        expected_checkpoint=checkpoint_snapshot(initial_file),
    )
    assert updated_file.revision == 1

    journal_source = "linux-systemd-journal:revision-test"
    initial_journal = save_journal_checkpoint(
        session,
        source_id=journal_source,
        journal_cursor="cursor-1",
        expected_checkpoint=None,
    )

    updated_journal = save_journal_checkpoint(
        session,
        source_id=journal_source,
        journal_cursor="cursor-2",
        expected_checkpoint=checkpoint_snapshot(initial_journal),
    )
    assert updated_journal.revision == 1
