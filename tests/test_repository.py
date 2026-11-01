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
)
from engine.database.repository import (
    DuplicateRecordError,
    MissingDetectionError,
    get_detection,
    get_incident,
    save_detection,
    save_incident,
)
from engine.models.detection import Detection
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
