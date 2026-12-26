from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import (
    DetectionEvent,
    DetectionRecord,
    EventRecord,
    IncidentRecord,
)
from engine.detectors.engine import DetectionEngine
from engine.models.collected_event import CollectedEvent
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



def test_pipeline_prevents_duplicates_after_processor_restart(
    session_factory,
):
    events = make_failed_attempts()

    # First process: persist detections and the correlated incident.
    first_processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    first_result = first_processor.process(events)

    assert len(first_result.detections) == 2
    assert len(first_result.incidents) == 1

    # Simulate a restart with a completely fresh detection engine.
    restarted_processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    replay_result = restarted_processor.process(events)

    assert replay_result.detections == []
    assert replay_result.incidents == []

    # The replay must not create additional database records.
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


def test_pipeline_persists_windows_log_clearing_detection(
    session_factory,
):
    from engine.detectors.windows_log_clearing import (
        detect_windows_log_clearing,
    )
    from tests.test_windows_log_clearing import make_log_clear_event

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_windows_log_clearing]
        ),
        session_factory=session_factory,
    )

    result = processor.process([make_log_clear_event()])

    assert len(result.detections) == 1
    assert result.detections[0].rule_id == "PHY-WIN-LOG-001"
    assert result.detections[0].severity == EventSeverity.HIGH

    assert count_records(session_factory, DetectionRecord) == 1


def make_sequenced_engine(detection_batches):
    """Return an engine that replays its last batch when retried."""
    batches = list(detection_batches)
    index = 0

    def sequenced_rule(events):
        nonlocal index

        if index < len(batches):
            batch = batches[index]
            index += 1
            return batch

        return batches[-1] if batches else []

    return DetectionEngine(rules=[sequenced_rule])


def make_detection_at(rule_id, event_id, timestamp, severity=EventSeverity.HIGH):
    detection = make_detection(rule_id, event_id)
    return detection.model_copy(
        update={
            "first_seen": timestamp,
            "last_seen": timestamp,
            "severity": severity,
        }
    )


def test_pipeline_enriches_existing_incident_across_batches(session_factory):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 5, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [
            make_detection_at(
                "PHY-AUTH-001", "event-c", later_seen,
                severity=EventSeverity.CRITICAL,
            )
        ],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    first_result = processor.process(events)
    second_result = processor.process(events)

    assert len(first_result.incidents) == 1
    assert len(second_result.detections) == 1
    assert len(second_result.incidents) == 1

    updated = second_result.incidents[0]
    assert updated.incident_id == first_result.incidents[0].incident_id
    assert len(updated.detection_ids) == 3
    assert updated.rule_ids == ["PHY-AUTH-001", "PHY-PROC-001"]
    assert updated.first_seen == first_seen
    assert updated.last_seen == later_seen
    assert updated.severity == EventSeverity.CRITICAL

    assert count_records(session_factory, DetectionRecord) == 3
    assert count_records(session_factory, IncidentRecord) == 1


def test_pipeline_preserves_investigating_status_when_enriching(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 3, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [make_detection_at("PHY-AUTH-001", "event-c", later_seen)],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    incident_id = initial_result.incidents[0].incident_id

    with session_factory() as session:
        with session.begin():
            incident = session.get(IncidentRecord, incident_id)
            incident.status = "investigating"

    result = processor.process(events)

    assert len(result.incidents) == 1
    assert result.incidents[0].incident_id == incident_id

    with session_factory() as session:
        incident = session.get(IncidentRecord, incident_id)
        assert incident.status == "investigating"
        assert len(incident.detection_ids) == 3


def test_pipeline_does_not_enrich_incident_outside_correlation_window(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    outside_window = datetime(2026, 11, 1, 10, 11, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [
            make_detection_at(
                "PHY-AUTH-001", "event-c", outside_window
            )
        ],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    original_incident_id = initial_result.incidents[0].incident_id

    result = processor.process(events)

    assert len(result.detections) == 1
    assert result.incidents == []
    assert count_records(session_factory, DetectionRecord) == 3
    assert count_records(session_factory, IncidentRecord) == 1

    with session_factory() as session:
        incident = session.get(IncidentRecord, original_incident_id)
        assert len(incident.detection_ids) == 2
        assert incident.last_seen == first_seen


def test_pipeline_never_reopens_or_enriches_resolved_incident(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 3, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [make_detection_at("PHY-AUTH-001", "event-c", later_seen)],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    incident_id = initial_result.incidents[0].incident_id

    with session_factory() as session:
        with session.begin():
            incident = session.get(IncidentRecord, incident_id)
            incident.status = "resolved"

    result = processor.process(events)

    assert len(result.detections) == 1
    assert result.incidents == []
    assert count_records(session_factory, DetectionRecord) == 3
    assert count_records(session_factory, IncidentRecord) == 1

    with session_factory() as session:
        incident = session.get(IncidentRecord, incident_id)
        assert incident.status == "resolved"
        assert len(incident.detection_ids) == 2
        assert incident.last_seen == first_seen


def test_pipeline_rolls_back_failed_enrichment_and_restores_engine_state(
    session_factory,
    monkeypatch,
):
    import engine.pipeline.processor as processor_module

    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 3, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [make_detection_at("PHY-AUTH-001", "event-c", later_seen)],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    incident_id = initial_result.incidents[0].incident_id
    original_state = engine.snapshot_state()

    def fail_enrichment(session, incident_id, detection_ids):
        raise RuntimeError("Simulated enrichment failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            processor_module,
            "enrich_incident",
            fail_enrichment,
        )

        with pytest.raises(
            RuntimeError,
            match="Simulated enrichment failure",
        ):
            processor.process(events)

    assert engine.snapshot_state() == original_state
    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 1

    with session_factory() as session:
        incident = session.get(IncidentRecord, incident_id)
        assert len(incident.detection_ids) == 2
        assert incident.last_seen == first_seen

    # Retry must process the detection because the failed transaction
    # restored the engine's deduplication state.
    result = processor.process(events)

    assert len(result.detections) == 1
    assert len(result.incidents) == 1
    assert count_records(session_factory, DetectionRecord) == 3

    with session_factory() as session:
        incident = session.get(IncidentRecord, incident_id)
        assert len(incident.detection_ids) == 3
        assert incident.last_seen == later_seen


def test_pipeline_can_enrich_and_create_incidents_in_same_batch(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 3, tzinfo=timezone.utc)

    existing_enrichment = make_detection_at(
        "PHY-AUTH-001", "event-c", later_seen
    )

    new_host_detection = make_detection_at(
        "PHY-AUTH-002", "event-new-a", later_seen
    ).model_copy(
        update={
            "source_host": "server-02",
            "source_ip": "192.168.1.200",
            "username": "service",
        }
    )

    new_host_detection_two = make_detection_at(
        "PHY-PROC-002", "event-new-b", later_seen
    ).model_copy(
        update={
            "source_host": "server-02",
            "source_ip": "192.168.1.200",
            "username": "service",
        }
    )

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [
            existing_enrichment,
            new_host_detection,
            new_host_detection_two,
        ],
    ])
    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    original_incident_id = initial_result.incidents[0].incident_id

    result = processor.process(events)

    assert len(result.detections) == 3
    assert len(result.incidents) == 2

    enriched = next(
        incident
        for incident in result.incidents
        if incident.incident_id == original_incident_id
    )
    newly_created = next(
        incident
        for incident in result.incidents
        if incident.incident_id != original_incident_id
    )

    assert len(enriched.detection_ids) == 3
    assert len(newly_created.detection_ids) == 2
    assert newly_created.source_host == "server-02"

    assert count_records(session_factory, DetectionRecord) == 5
    assert count_records(session_factory, IncidentRecord) == 2


def test_pipeline_does_not_arbitrarily_enrich_ambiguous_incidents(
    session_factory,
):
    from engine.correlation.engine import correlate_detections
    from engine.database.repository import (
        save_detection_if_absent,
        save_incident,
    )

    timestamp = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    first_pair = [
        make_detection_at("PHY-AUTH-101", "event-101", timestamp),
        make_detection_at("PHY-PROC-101", "event-102", timestamp),
    ]
    second_pair = [
        make_detection_at("PHY-AUTH-102", "event-201", timestamp),
        make_detection_at("PHY-PROC-102", "event-202", timestamp),
    ]

    with session_factory() as session:
        with session.begin():
            for detection in first_pair + second_pair:
                save_detection_if_absent(session, detection)

            first_incident = correlate_detections(first_pair)[0]
            second_incident = correlate_detections(second_pair)[0]

            save_incident(session, first_incident)
            save_incident(session, second_incident)

    ambiguous_detection = make_detection_at(
        "PHY-AUTH-103",
        "event-301",
        timestamp,
    )

    processor = EventProcessor(
        detection_engine=make_sequenced_engine(
            [[ambiguous_detection]]
        ),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts())

    assert len(result.detections) == 1
    assert result.incidents == []

    assert count_records(session_factory, DetectionRecord) == 5
    assert count_records(session_factory, IncidentRecord) == 2

    with session_factory() as session:
        incidents = session.scalars(
            select(IncidentRecord).order_by(
                IncidentRecord.incident_id
            )
        ).all()

        assert len(incidents) == 2

        for incident in incidents:
            assert len(incident.detection_ids) == 2
            assert len(incident.rule_ids) == 2
            assert "event-301" not in incident.event_ids
            assert incident.status == "open"


def test_pipeline_returns_one_final_incident_when_enriched_multiple_times(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 2, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at("PHY-AUTH-001", "event-a", first_seen),
            make_detection_at("PHY-PROC-001", "event-b", first_seen),
        ],
        [
            make_detection_at("PHY-AUTH-001", "event-c", later_seen),
            make_detection_at("PHY-PROC-001", "event-d", later_seen),
        ],
    ])

    processor = EventProcessor(engine, session_factory=session_factory)
    events = make_failed_attempts()

    initial_result = processor.process(events)
    original_incident_id = initial_result.incidents[0].incident_id

    result = processor.process(events)

    assert len(result.detections) == 2
    assert len(result.incidents) == 1

    updated = result.incidents[0]
    assert updated.incident_id == original_incident_id
    assert len(updated.detection_ids) == 4
    assert updated.event_ids == [
        "event-a",
        "event-b",
        "event-c",
        "event-d",
    ]
    assert updated.last_seen == later_seen

    assert count_records(session_factory, DetectionRecord) == 4
    assert count_records(session_factory, IncidentRecord) == 1


def make_collected_events(events=None):
    """Wrap test events with stable source identity and raw JSONL evidence."""
    events = events or make_failed_attempts()

    return [
        CollectedEvent.from_source(
            security_event=event,
            raw_payload=(
                '{"event_id": "' + event.event_id
                + '", "action": "login_failed"}'
            ),
            raw_payload_format="jsonl",
            source_id="test-auth-source",
            source_record_id=f"record-{event.event_id}",
        )
        for event in events
    ]


def test_collected_pipeline_persists_raw_and_normalized_events(
    session_factory,
):
    from engine.detectors.brute_force import detect_brute_force

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force]
        ),
        session_factory=session_factory,
    )
    collected_events = make_collected_events()

    result = processor.process_collected(collected_events)

    assert result.events_processed == 5
    assert len(result.detections) == 1
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5

    with session_factory() as session:
        records = session.scalars(
            select(EventRecord).order_by(EventRecord.event_id)
        ).all()

        assert len(records) == 5

        for record in records:
            original = next(
                item for item in collected_events
                if item.security_event.event_id == record.event_id
            )

            assert record.raw_payload == original.raw_payload
            assert record.raw_payload_format == "jsonl"
            assert record.source_id == original.source_id
            assert record.source_record_id == original.source_record_id
            assert record.content_hash == original.content_hash
            assert record.normalized_payload == (
                original.security_event.model_dump(mode="json")
            )


def test_collected_pipeline_replay_is_idempotent_after_restart(
    session_factory,
):
    from engine.detectors.brute_force import detect_brute_force

    collected_events = make_collected_events()

    first_processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force]
        ),
        session_factory=session_factory,
    )
    first_result = first_processor.process_collected(collected_events)

    assert len(first_result.detections) == 1
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5

    restarted_processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force]
        ),
        session_factory=session_factory,
    )
    replay_result = restarted_processor.process_collected(
        collected_events
    )

    assert replay_result.detections == []
    assert replay_result.incidents == []

    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5


def test_collected_pipeline_rolls_back_missing_evidence_and_engine_state(
    session_factory,
):
    from engine.database.repository import MissingEventError

    def rule_with_missing_evidence(events):
        return [make_detection("PHY-TEST-001", "missing-event")]

    engine = DetectionEngine(rules=[rule_with_missing_evidence])
    processor = EventProcessor(
        detection_engine=engine,
        session_factory=session_factory,
    )
    collected_events = make_collected_events()
    original_state = engine.snapshot_state()

    with pytest.raises(
        MissingEventError,
        match="not persisted",
    ):
        processor.process_collected(collected_events)

    assert engine.snapshot_state() == original_state

    assert count_records(session_factory, EventRecord) == 0
    assert count_records(session_factory, DetectionRecord) == 0
    assert count_records(session_factory, DetectionEvent) == 0
    assert count_records(session_factory, IncidentRecord) == 0



def test_collected_pipeline_rolls_back_when_checkpoint_callback_fails(
    session_factory,
):
    from engine.detectors.brute_force import detect_brute_force

    engine = DetectionEngine(rules=[detect_brute_force])
    processor = EventProcessor(
        detection_engine=engine,
        session_factory=session_factory,
    )
    collected_events = make_collected_events()
    original_state = engine.snapshot_state()

    def fail_checkpoint(session):
        # Confirm the callback runs after the batch writes, but
        # before the transaction commits.
        assert session.scalar(
            select(func.count()).select_from(EventRecord)
        ) == 5
        assert session.scalar(
            select(func.count()).select_from(DetectionRecord)
        ) == 1
        assert session.scalar(
            select(func.count()).select_from(DetectionEvent)
        ) == 5

        raise RuntimeError("Simulated checkpoint persistence failure")

    with pytest.raises(
        RuntimeError,
        match="Simulated checkpoint persistence failure",
    ):
        processor.process_collected(
            collected_events,
            checkpoint_callback=fail_checkpoint,
        )

    assert engine.snapshot_state() == original_state

    assert count_records(session_factory, EventRecord) == 0
    assert count_records(session_factory, DetectionRecord) == 0
    assert count_records(session_factory, DetectionEvent) == 0
    assert count_records(session_factory, IncidentRecord) == 0


def test_pipeline_correlates_unassigned_detections_across_batches(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 5, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at(
                "PHY-AUTH-201",
                "event-cross-batch-a",
                first_seen,
            )
        ],
        [
            make_detection_at(
                "PHY-PROC-201",
                "event-cross-batch-b",
                later_seen,
            )
        ],
    ])

    processor = EventProcessor(
        detection_engine=engine,
        session_factory=session_factory,
    )
    events = make_failed_attempts()

    first_result = processor.process(events)
    second_result = processor.process(events)

    # Neither batch alone contains enough distinct rules to form an incident.
    assert len(first_result.detections) == 1
    assert first_result.incidents == []

    assert len(second_result.detections) == 1

    # The second batch should correlate with the earlier unassigned detection.
    assert len(second_result.incidents) == 1

    incident = second_result.incidents[0]
    assert set(incident.rule_ids) == {
        "PHY-AUTH-201",
        "PHY-PROC-201",
    }
    assert set(incident.event_ids) == {
        "event-cross-batch-a",
        "event-cross-batch-b",
    }
    assert len(incident.detection_ids) == 2
    assert incident.first_seen == first_seen
    assert incident.last_seen == later_seen

    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 1


def test_pipeline_does_not_correlate_stale_unassigned_detections(
    session_factory,
):
    first_seen = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
    later_seen = datetime(2026, 11, 1, 10, 11, tzinfo=timezone.utc)

    engine = make_sequenced_engine([
        [
            make_detection_at(
                "PHY-AUTH-301",
                "event-stale-a",
                first_seen,
            )
        ],
        [
            make_detection_at(
                "PHY-PROC-301",
                "event-stale-b",
                later_seen,
            )
        ],
    ])

    processor = EventProcessor(
        detection_engine=engine,
        session_factory=session_factory,
    )
    events = make_failed_attempts()

    first_result = processor.process(events)
    second_result = processor.process(events)

    assert len(first_result.detections) == 1
    assert first_result.incidents == []

    assert len(second_result.detections) == 1
    assert second_result.incidents == []

    assert count_records(session_factory, DetectionRecord) == 2
    assert count_records(session_factory, IncidentRecord) == 0

def test_pipeline_does_not_reuse_historical_ambiguous_detection_for_correlation(
    session_factory,
):
    from engine.correlation.engine import correlate_detections
    from engine.database.repository import (
        save_detection_if_absent,
        save_incident,
    )

    timestamp = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    first_pair = [
        make_detection_at("PHY-AUTH-101", "event-101", timestamp),
        make_detection_at("PHY-PROC-101", "event-102", timestamp),
    ]

    second_pair = [
        make_detection_at(
            "PHY-AUTH-102",
            "event-201",
            timestamp,
        ).model_copy(update={"source_ip": "192.168.1.101"}),
        make_detection_at(
            "PHY-PROC-102",
            "event-202",
            timestamp,
        ).model_copy(update={"source_ip": "192.168.1.101"}),
    ]

    with session_factory() as session:
        with session.begin():
            for detection in first_pair + second_pair:
                save_detection_if_absent(session, detection)

            save_incident(session, correlate_detections(first_pair)[0])
            save_incident(session, correlate_detections(second_pair)[0])

    ambiguous_detection = make_detection_at(
        "PHY-AUTH-103",
        "event-301",
        timestamp,
    ).model_copy(update={"source_ip": None})

    later_detection = make_detection_at(
        "PHY-PROC-103",
        "event-302",
        timestamp,
    ).model_copy(update={"source_ip": "192.168.1.200"})

    processor = EventProcessor(
        detection_engine=make_sequenced_engine([
            [ambiguous_detection],
            [later_detection],
        ]),
        session_factory=session_factory,
    )

    events = make_failed_attempts()

    first_result = processor.process(events)
    second_result = processor.process(events)

    assert len(first_result.detections) == 1
    assert first_result.incidents == []

    assert len(second_result.detections) == 1
    assert second_result.incidents == []

    assert count_records(session_factory, DetectionRecord) == 6
    assert count_records(session_factory, IncidentRecord) == 2

def test_pipeline_enriches_unique_historical_unassigned_detection(
    session_factory,
):
    from engine.correlation.engine import correlate_detections
    from engine.database.repository import (
        save_detection_if_absent,
        save_incident,
    )

    timestamp = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    existing_pair = [
        make_detection_at("PHY-AUTH-401", "event-401", timestamp),
        make_detection_at("PHY-PROC-401", "event-402", timestamp),
    ]

    historical_detection = make_detection_at(
        "PHY-AUTH-402",
        "event-403",
        timestamp,
    )

    with session_factory() as session:
        with session.begin():
            for detection in existing_pair:
                save_detection_if_absent(session, detection)

            save_detection_if_absent(session, historical_detection)

            incident = correlate_detections(existing_pair)[0]
            save_incident(session, incident)

    original_incident_id = incident.incident_id

    unrelated_detection = make_detection_at(
        "PHY-AUTH-403",
        "event-404",
        timestamp,
    ).model_copy(
        update={
            "source_host": "server-02",
            "source_ip": "192.168.1.200",
            "username": "service",
        }
    )

    processor = EventProcessor(
        detection_engine=make_sequenced_engine([
            [unrelated_detection],
        ]),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts())

    assert len(result.detections) == 1
    assert len(result.incidents) == 1

    updated_incident = result.incidents[0]

    assert updated_incident.incident_id == original_incident_id
    assert set(updated_incident.detection_ids) == {
        item.detection_id for item in existing_pair
    } | {historical_detection.detection_id}

    assert "event-403" in updated_incident.event_ids

    assert count_records(session_factory, DetectionRecord) == 4
    assert count_records(session_factory, IncidentRecord) == 1


def test_pipeline_skips_disabled_builtin_rule_but_runs_custom_rules(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "pipeline.admin",
            "Strong-Pipeline-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=False,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    custom_rule_calls = []

    def custom_rule(events):
        custom_rule_calls.append(len(events))
        return []

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force, custom_rule],
        ),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts())

    assert result.detections == []
    assert custom_rule_calls == [len(make_failed_attempts())]
    assert count_records(session_factory, DetectionRecord) == 0


def test_pipeline_runs_builtin_rule_when_no_override_exists(
    session_factory,
):
    from engine.detectors.brute_force import detect_brute_force

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force],
        ),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts())

    assert any(
        detection.rule_id == "PHY-AUTH-001"
        for detection in result.detections
    )
    assert count_records(session_factory, DetectionRecord) >= 1


def test_pipeline_uses_configured_detection_threshold(session_factory):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "threshold.admin",
            "Strong-Threshold-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=True,
                threshold=3,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )

    result = processor.process(make_failed_attempts(count=3))

    assert any(
        detection.rule_id == "PHY-AUTH-001"
        for detection in result.detections
    )


def test_pipeline_uses_configured_detection_window(session_factory):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "window.admin",
            "Strong-Window-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=True,
                threshold=5,
                window_seconds=400,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )

    result = processor.process(
        make_failed_attempts(count=5, interval=90)
    )

    assert any(
        detection.rule_id == "PHY-AUTH-001"
        for detection in result.detections
    )


def test_pipeline_uses_configured_sudo_threshold(session_factory):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.sudo_authentication import (
        detect_sudo_authentication_failures,
    )
    from tests.test_sudo_authentication import make_failures

    with session_factory() as session:
        admin = create_analyst(
            session,
            "sudo.threshold.admin",
            "Strong-Sudo-Threshold-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-LINUX-SUDO-001",
                enabled=True,
                threshold=3,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures],
        ),
        session_factory=session_factory,
    )

    result = processor.process(make_failures(count=3))

    assert any(
        detection.rule_id == "PHY-LINUX-SUDO-001"
        for detection in result.detections
    )


def test_collected_authentication_threshold_spans_batches(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "cross.batch.auth.admin",
            "Strong-Cross-Batch-Auth-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force],
        ),
        session_factory=session_factory,
    )

    events = make_failed_attempts(count=5)

    first_result = processor.process_collected(
        make_collected_events(events[:3])
    )

    assert first_result.detections == []
    assert count_records(session_factory, EventRecord) == 3

    second_batch = make_collected_events(events[3:])
    second_result = processor.process_collected(second_batch)

    assert len(second_result.detections) == 1
    detection = second_result.detections[0]

    assert detection.rule_id == "PHY-AUTH-001"
    assert set(detection.event_ids) == {
        event.event_id for event in events
    }

    replay_result = processor.process_collected(second_batch)

    assert replay_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5


def test_collected_sudo_threshold_spans_batches(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.sudo_authentication import (
        detect_sudo_authentication_failures,
    )
    from tests.test_sudo_authentication import make_failures

    with session_factory() as session:
        admin = create_analyst(
            session,
            "cross.batch.sudo.admin",
            "Strong-Cross-Batch-Sudo-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-LINUX-SUDO-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures],
        ),
        session_factory=session_factory,
    )

    events = make_failures(count=5)

    first_result = processor.process_collected(
        make_collected_events(events[:3])
    )

    assert first_result.detections == []
    assert count_records(session_factory, EventRecord) == 3

    second_batch = make_collected_events(events[3:])
    second_result = processor.process_collected(second_batch)

    assert len(second_result.detections) == 1
    detection = second_result.detections[0]

    assert detection.rule_id == "PHY-LINUX-SUDO-001"
    assert set(detection.event_ids) == {
        event.event_id for event in events
    }

    replay_result = processor.process_collected(second_batch)

    assert replay_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5


def test_collected_authentication_threshold_excludes_expired_history(
    session_factory,
):
    from datetime import timedelta

    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "expired.auth.admin",
            "Strong-Expired-Auth-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force],
        ),
        session_factory=session_factory,
    )

    events = make_failed_attempts(count=5)
    first_batch = events[:3]
    second_batch = [
        event.model_copy(
            update={
                "timestamp": event.timestamp + timedelta(seconds=600)
            }
        )
        for event in events[3:]
    ]

    first_result = processor.process_collected(
        make_collected_events(first_batch)
    )
    second_result = processor.process_collected(
        make_collected_events(second_batch)
    )

    assert first_result.detections == []
    assert second_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 0


def test_collected_sudo_threshold_excludes_expired_history(
    session_factory,
):
    from datetime import timedelta

    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.sudo_authentication import (
        detect_sudo_authentication_failures,
    )
    from tests.test_sudo_authentication import make_failures

    with session_factory() as session:
        admin = create_analyst(
            session,
            "expired.sudo.admin",
            "Strong-Expired-Sudo-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-LINUX-SUDO-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures],
        ),
        session_factory=session_factory,
    )

    events = make_failures(count=5)
    first_batch = events[:3]
    second_batch = [
        event.model_copy(
            update={
                "timestamp": event.timestamp + timedelta(seconds=600)
            }
        )
        for event in events[3:]
    ]

    first_result = processor.process_collected(
        make_collected_events(first_batch)
    )
    second_result = processor.process_collected(
        make_collected_events(second_batch)
    )

    assert first_result.detections == []
    assert second_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 0


def test_collected_authentication_threshold_survives_processor_restart(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.brute_force import detect_brute_force

    with session_factory() as session:
        admin = create_analyst(
            session,
            "restart.auth.admin",
            "Strong-Restart-Auth-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-AUTH-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    first_processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )

    events = make_failed_attempts(count=5)

    first_result = first_processor.process_collected(
        make_collected_events(events[:3])
    )

    assert first_result.detections == []
    assert count_records(session_factory, EventRecord) == 3

    # Simulate a restart: discard the first processor and engine.
    restarted_processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )

    second_batch = make_collected_events(events[3:])
    second_result = restarted_processor.process_collected(second_batch)

    assert len(second_result.detections) == 1
    assert second_result.detections[0].rule_id == "PHY-AUTH-001"
    assert set(second_result.detections[0].event_ids) == {
        event.event_id for event in events
    }

    # A further restart and replay must not create another detection.
    replay_processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    replay_result = replay_processor.process_collected(second_batch)

    assert replay_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5


def test_collected_sudo_threshold_survives_processor_restart(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import DetectionRuleSetting
    from engine.detectors.sudo_authentication import (
        detect_sudo_authentication_failures,
    )
    from tests.test_sudo_authentication import make_failures

    with session_factory() as session:
        admin = create_analyst(
            session,
            "restart.sudo.admin",
            "Strong-Restart-Sudo-Password-123!",
            role="admin",
        )
        session.add(
            DetectionRuleSetting(
                rule_id="PHY-LINUX-SUDO-001",
                enabled=True,
                threshold=5,
                window_seconds=300,
                updated_by_user_id=admin.user_id,
            )
        )
        session.commit()

    first_processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures]
        ),
        session_factory=session_factory,
    )

    events = make_failures(count=5)

    first_result = first_processor.process_collected(
        make_collected_events(events[:3])
    )

    assert first_result.detections == []
    assert count_records(session_factory, EventRecord) == 3

    # Simulate a restart with a fresh processor and detection engine.
    restarted_processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures]
        ),
        session_factory=session_factory,
    )

    second_batch = make_collected_events(events[3:])
    second_result = restarted_processor.process_collected(second_batch)

    assert len(second_result.detections) == 1
    assert second_result.detections[0].rule_id == "PHY-LINUX-SUDO-001"
    assert set(second_result.detections[0].event_ids) == {
        event.event_id for event in events
    }

    # Replaying after another restart must remain idempotent.
    replay_processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_authentication_failures]
        ),
        session_factory=session_factory,
    )
    replay_result = replay_processor.process_collected(second_batch)

    assert replay_result.detections == []
    assert count_records(session_factory, EventRecord) == 5
    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, DetectionEvent) == 5


def test_event_processor_serializes_concurrent_processing(
    session_factory,
    monkeypatch,
):
    from threading import Event, Thread

    processor = EventProcessor(
        detection_engine=make_engine(),
        session_factory=session_factory,
    )

    first_entered = Event()
    release_first = Event()
    second_started = Event()
    second_entered = Event()
    errors = []

    def controlled_processing(
        events,
        collected_events=None,
        checkpoint_callback=None,
    ):
        import threading

        if threading.current_thread().name == "first-processor-call":
            first_entered.set()
            if not release_first.wait(timeout=5):
                raise RuntimeError("Timed out waiting to release first call")
        else:
            second_entered.set()

        return None

    monkeypatch.setattr(
        processor,
        "_process_locked",
        controlled_processing,
    )

    def run_processing():
        try:
            import threading

            if threading.current_thread().name == "second-processor-call":
                second_started.set()

            processor.process([])
        except Exception as exc:
            errors.append(exc)

    first = Thread(target=run_processing, name="first-processor-call")
    second = Thread(target=run_processing, name="second-processor-call")

    first.start()
    assert first_entered.wait(timeout=5)

    second.start()
    assert second_started.wait(timeout=5)

    try:
        assert not second_entered.wait(timeout=0.2)
    finally:
        release_first.set()

    first.join(timeout=5)
    second.join(timeout=5)

    assert not first.is_alive()
    assert not second.is_alive()
    assert not errors
    assert second_entered.is_set()
