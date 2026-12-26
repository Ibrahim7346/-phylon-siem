import pytest

from fastapi.testclient import TestClient

from api.main import create_app
from api.schemas import IncidentDetailResponse
from api.services.ai_evidence import (
    build_incident_evidence_snapshot,
    hash_incident_evidence_snapshot,
)
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.pipeline.processor import EventProcessor
from tests.test_api import (
    make_analyst_headers,
    make_failed_attempts,
    make_ingestion_headers,
    make_secondary_detection,
)


@pytest.fixture
def incident_detail(session_factory):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force, make_secondary_detection],
        ),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app) as client:
        ingestion = client.post(
            "/api/v1/events",
            json={
                "events": [
                    event.model_dump(mode="json")
                    for event in make_failed_attempts()
                ]
            },
            headers=make_ingestion_headers(session_factory),
        )
        assert ingestion.status_code == 200

        incident_id = ingestion.json()["incidents"][0]["incident_id"]
        response = client.get(
            f"/api/v1/incidents/{incident_id}",
            headers=make_analyst_headers(session_factory, role="analyst"),
        )
        assert response.status_code == 200

        yield IncidentDetailResponse.model_validate(response.json())


def test_builds_deduplicated_allowlisted_incident_snapshot(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    assert len(snapshot.detections) == 2
    assert len(snapshot.events) == len(incident_detail.incident.event_ids)
    assert {
        event.event_id for event in snapshot.events
    } == set(incident_detail.incident.event_ids)

    serialized = snapshot.model_dump(mode="json")
    assert "raw_payload" not in str(serialized)
    assert "attributes" not in str(serialized)
    assert "timeline" not in serialized


def test_snapshot_hash_is_deterministic(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    first_hash = hash_incident_evidence_snapshot(snapshot)
    second_hash = hash_incident_evidence_snapshot(snapshot)

    assert first_hash == second_hash
    assert len(first_hash) == 64
    assert all(char in "0123456789abcdef" for char in first_hash)


def test_rejects_missing_detection_evidence(incident_detail):
    incomplete = incident_detail.model_copy(
        update={"detections": incident_detail.detections[:1]}
    )

    with pytest.raises(ValueError, match="detection evidence"):
        build_incident_evidence_snapshot(incomplete)


def test_rejects_missing_event_evidence(incident_detail):
    detection = incident_detail.detections[0].model_copy(
        update={"events": []}
    )
    incomplete = incident_detail.model_copy(
        update={
            "detections": [
                detection,
                *incident_detail.detections[1:],
            ]
        }
    )

    with pytest.raises(ValueError, match="event evidence"):
        build_incident_evidence_snapshot(incomplete)


def test_rejects_conflicting_duplicate_event_records(incident_detail):
    first = incident_detail.detections[0]
    second = incident_detail.detections[1]
    shared_id = next(
        event.event_id
        for event in first.events
        if event.event_id in second.event_ids
    )

    altered_events = [
        event.model_copy(update={"content_hash": "f" * 64})
        if event.event_id == shared_id else event
        for event in second.events
    ]
    altered_second = second.model_copy(update={"events": altered_events})
    conflicting = incident_detail.model_copy(
        update={
            "detections": [first, altered_second]
        }
    )

    with pytest.raises(ValueError, match="Conflicting records"):
        build_incident_evidence_snapshot(conflicting)


def test_rejects_invalid_event_content_hash(incident_detail):
    detection = incident_detail.detections[0]
    event = detection.events[0].model_copy(
        update={"content_hash": "not-a-valid-hash"}
    )
    altered_detection = detection.model_copy(
        update={"events": [event, *detection.events[1:]]}
    )
    altered = incident_detail.model_copy(
        update={
            "detections": [
                altered_detection,
                *incident_detail.detections[1:],
            ]
        }
    )

    with pytest.raises(ValueError, match="Invalid stored event content hash"):
        build_incident_evidence_snapshot(altered)


def test_rejects_duplicate_incident_event_ids(incident_detail):
    incident = incident_detail.incident.model_copy(
        update={
            "event_ids": [
                *incident_detail.incident.event_ids,
                incident_detail.incident.event_ids[0],
            ]
        }
    )
    altered = incident_detail.model_copy(update={"incident": incident})

    with pytest.raises(ValueError, match="Duplicate incident event IDs"):
        build_incident_evidence_snapshot(altered)


def test_rejects_snapshot_exceeding_size_limit(incident_detail, monkeypatch):
    import api.services.ai_evidence as evidence_module

    monkeypatch.setattr(evidence_module, "MAX_SNAPSHOT_BYTES", 1)

    with pytest.raises(ValueError, match="exceeds the size limit"):
        build_incident_evidence_snapshot(incident_detail)
