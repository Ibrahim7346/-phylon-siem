import pytest
from datetime import datetime, timezone

from engine.connectors import ConnectorBatch
from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent


def make_event(event_id="connector-test-001"):
    return SecurityEvent(
        event_id=event_id,
        timestamp=datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc),
        source_host="connector-host",
        source_type="connector_test",
        event_category="authentication",
        event_action="login_failure",
    )


def make_evidence(event, source_id="connector:test"):
    return CollectedEvent.from_source(
        security_event=event,
        raw_payload='{"message":"test event"}',
        raw_payload_format="json",
        source_id=source_id,
        source_record_id=event.event_id,
    )


def test_connector_batch_accepts_matching_event_and_evidence():
    event = make_event()
    evidence = make_evidence(event)

    batch = ConnectorBatch(
        events=[event],
        collected_events=[evidence],
        checkpoint_data={"cursor": "cursor-001"},
    )

    assert batch.events == [event]
    assert batch.collected_events == [evidence]
    assert batch.checkpoint_data == {"cursor": "cursor-001"}


def test_connector_batch_rejects_different_collection_lengths():
    event = make_event()

    with pytest.raises(
        ValueError,
        match="same records",
    ):
        ConnectorBatch(
            events=[event],
            collected_events=[],
            checkpoint_data={},
        )


def test_connector_batch_rejects_event_evidence_mismatch():
    event = make_event("connector-test-001")
    different_event = make_event("connector-test-002")
    evidence = make_evidence(different_event)

    with pytest.raises(
        ValueError,
        match="does not match its collected evidence",
    ):
        ConnectorBatch(
            events=[event],
            collected_events=[evidence],
            checkpoint_data={},
        )


@pytest.mark.parametrize(
    "events,collected_events,checkpoint_data,error",
    [
        ("invalid", [], {}, TypeError),
        ([], "invalid", {}, TypeError),
        ([], [], [], TypeError),
    ],
)
def test_connector_batch_rejects_invalid_collection_types(
    events,
    collected_events,
    checkpoint_data,
    error,
):
    with pytest.raises(error):
        ConnectorBatch(
            events=events,
            collected_events=collected_events,
            checkpoint_data=checkpoint_data,
        )


@pytest.mark.parametrize(
    "checkpoint_data",
    [
        {"invalid": object()},
        {"invalid": float("nan")},
        {"invalid": float("inf")},
    ],
)
def test_connector_batch_rejects_non_json_checkpoint_values(
    checkpoint_data,
):
    with pytest.raises(
        ValueError,
        match="JSON-compatible",
    ):
        ConnectorBatch(
            events=[],
            collected_events=[],
            checkpoint_data=checkpoint_data,
        )


def test_connector_batch_defensively_copies_nested_checkpoint_data():
    original = {
        "cursor": "cursor-001",
        "metadata": {"page": 1},
    }

    batch = ConnectorBatch(
        events=[],
        collected_events=[],
        checkpoint_data=original,
    )

    original["metadata"]["page"] = 99

    assert batch.checkpoint_data["metadata"]["page"] == 1


def test_connector_batch_copies_input_collections():
    event = make_event()
    evidence = make_evidence(event)

    events = [event]
    collected_events = [evidence]

    batch = ConnectorBatch(
        events=events,
        collected_events=collected_events,
        checkpoint_data={},
    )

    events.clear()
    collected_events.clear()

    assert batch.events == [event]
    assert batch.collected_events == [evidence]
