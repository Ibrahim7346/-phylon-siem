from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import DetectionRecord, IncidentRecord
from engine.detectors.engine import DetectionEngine
from engine.models.detection import Detection
from engine.models.event import EventSeverity
from engine.pipeline.processor import EventProcessor
from tests.test_brute_force import make_failed_attempts


@pytest.fixture
def session_factory():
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

    factory = sessionmaker(
        bind=test_engine,
        expire_on_commit=False,
    )

    yield factory

    Base.metadata.drop_all(test_engine)
    test_engine.dispose()


def make_detection(rule_id, event_id):
    now = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    return Detection(
        rule_id=rule_id,
        title=f"Test detection {rule_id}",
        description="Synthetic pipeline test detection.",
        severity=EventSeverity.HIGH,
        source_host="ubuntu-endpoint",
        source_ip="192.168.1.100",
        username="admin",
        first_seen=now,
        last_seen=now,
        event_count=1,
        event_ids=[event_id],
    )


def make_engine():
    def authentication_rule(events):
        return [make_detection("PHY-AUTH-001", "event-0")]

    def process_rule(events):
        return [make_detection("PHY-PROC-001", "event-1")]

    return DetectionEngine(
        rules=[authentication_rule, process_rule]
    )


def count_records(session_factory, model):
    with session_factory() as session:
        return session.scalar(
            select(func.count()).select_from(model)
        )


def test_pipeline_persists_detections_and_incident(session_factory):
    processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts())

    assert len(result.detections) == 2
    assert len(result.incidents) == 1

    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 1


def test_pipeline_suppresses_successfully_processed_duplicates(
    session_factory,
):
    processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    events = make_failed_attempts()

    first_result = processor.process(events)
    second_result = processor.process(events)

    assert len(first_result.detections) == 2
    assert len(first_result.incidents) == 1

    assert second_result.detections == []
    assert second_result.incidents == []

    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 1


def test_pipeline_rolls_back_and_restores_state_after_failure(
    session_factory,
    monkeypatch,
):
    import engine.pipeline.processor as processor_module

    processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    events = make_failed_attempts()

    def fail_incident_save(session, incident):
        raise RuntimeError("Simulated incident persistence failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            processor_module,
            "save_incident",
            fail_incident_save,
        )

        with pytest.raises(
            RuntimeError,
            match="Simulated incident persistence failure",
        ):
            processor.process(events)

    assert count_records(session_factory, DetectionRecord) == 0
    assert count_records(session_factory, IncidentRecord) == 0

    # Retry after the failure: detections must not be suppressed.
    result = processor.process(events)

    assert len(result.detections) == 2
    assert len(result.incidents) == 1

    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 1
