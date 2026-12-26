import csv
import io
from datetime import datetime, timezone

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import EventRecord, IncidentRecord, SecurityAuditEvent
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.pipeline.processor import EventProcessor

from api.main import _record_security_audit, create_app
from tests.test_brute_force import make_failed_attempts


@pytest.fixture
def session_factory():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    from sqlalchemy import event

    @event.listens_for(test_engine, "connect")
    def enable_foreign_keys(connection, record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(test_engine)

    factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        expire_on_commit=False,
    )

    yield factory

    Base.metadata.drop_all(test_engine)
    test_engine.dispose()


def get_security_audit_events(session_factory):
    with session_factory() as session:
        return session.scalars(
            select(SecurityAuditEvent).order_by(SecurityAuditEvent.id)
        ).all()



def make_ingestion_headers(session_factory, username="api.ingester"):
    """Create an enabled admin and return a dedicated ingestion bearer token."""
    from engine.auth.ingestion_service import create_ingestion_token
    from engine.auth.service import create_analyst

    with session_factory() as session:
        admin = create_analyst(
            session,
            username,
            "Strong-Ingestion-Admin-Password-123!",
            role="admin",
        )
        _, token = create_ingestion_token(
            session,
            label="API test ingestion",
            created_by_user_id=admin.user_id,
        )
        session.commit()

    return {"Authorization": f"Bearer {token}"}

def make_analyst_headers(
    session_factory,
    username="api.reader",
    role="read_only",
):
    """Create an analyst with the requested role and return bearer headers."""
    from engine.auth.service import authenticate_analyst, create_analyst

    password = "Strong-Reader-Password-123!"

    with session_factory() as session:
        create_analyst(
            session,
            username,
            password,
            role=role,
        )
        _, token = authenticate_analyst(
            session,
            username,
            password,
        )
        session.commit()

    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_headers(session_factory):
    return make_analyst_headers(session_factory)


@pytest.fixture
def client(session_factory):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_brute_force],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        yield test_client


def test_health_check(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_authentication_responses_are_not_cached(client, session_factory):
    from engine.auth.service import create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "cache.test",
            "Strong-Cache-Test-Password-123!",
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "cache.test",
            "password": "Strong-Cache-Test-Password-123!",
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["permissions-policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )


def test_api_ingestion_persists_event_evidence(client, session_factory):
    events = make_failed_attempts()

    response = client.post(
        "/api/v1/events",
        json={"events": [
            event.model_dump(mode="json")
            for event in events
        ]},
        headers=client.ingestion_headers,
    )

    assert response.status_code == 200

    with session_factory() as session:
        records = session.scalars(
            select(EventRecord).order_by(EventRecord.event_id)
        ).all()

    assert len(records) == len(events)

    records_by_id = {record.event_id: record for record in records}

    for event in events:
        record = records_by_id[event.event_id]

        assert record.source_id == "phylon-api:v1"
        assert record.source_record_id == event.event_id
        assert record.source_type == event.source_type
        assert record.raw_payload_format == "json"
        assert event.event_id in record.raw_payload
        assert record.normalized_payload["event_id"] == event.event_id
        assert len(record.content_hash) == 64


def test_event_batch_rejects_empty_events(client):
    response = client.post(
        "/api/v1/events",
        json={"events": []},
        headers=client.ingestion_headers,
    )

    assert response.status_code == 422


def test_event_batch_rejects_more_than_500_events(client):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    response = client.post(
        "/api/v1/events",
        json={"events": events * 101},
        headers=client.ingestion_headers,
    )

    assert response.status_code == 422


def test_ingestion_detects_brute_force(client):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    response = client.post(
        "/api/v1/events",
        json={"events": events},
        headers=client.ingestion_headers,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["detection_count"] == 1
    assert result["incident_count"] == 0

    detection = result["detections"][0]

    assert detection["rule_id"] == "PHY-AUTH-001"
    assert detection["severity"] == "high"
    assert detection["source_ip"] == "192.168.1.100"
    assert detection["username"] == "admin"
    assert detection["event_count"] == 5


def test_duplicate_batch_does_not_create_duplicate_detection(client):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    first = client.post(
        "/api/v1/events",
        json={"events": events},
        headers=client.ingestion_headers,
    )

    second = client.post(
        "/api/v1/events",
        json={"events": events},
        headers=client.ingestion_headers,
    )

    assert first.status_code == 200
    assert first.json()["detection_count"] == 1

    assert second.status_code == 200
    assert second.json()["detection_count"] == 0


def test_list_events_requires_authentication(client):
    response = client.get("/api/v1/events")

    assert response.status_code == 401


def test_event_source_types_requires_authentication(client):
    response = client.get("/api/v1/events/source-types")

    assert response.status_code == 401


def test_event_source_types_returns_distinct_sorted_values(
    client, analyst_headers
):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": events},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    response = client.get(
        "/api/v1/events/source-types",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    source_types = response.json()
    assert source_types == sorted(set(source_types))
    assert "linux" in source_types


def test_list_events_returns_persisted_records(client, analyst_headers):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    response = client.get(
        "/api/v1/events",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    records = response.json()
    assert len(records) == len(events)

    timestamps = [record["event_timestamp"] for record in records]
    assert timestamps == sorted(timestamps, reverse=True)

    for record in records:
        assert record["source_id"] == "phylon-api:v1"
        assert record["raw_payload_format"] == "json"
        assert len(record["content_hash"]) == 64
        assert "raw_payload" not in record

    page = client.get(
        "/api/v1/events",
        params={"limit": 1, "offset": 1},
        headers=analyst_headers,
    )
    assert page.status_code == 200
    assert len(page.json()) == 1
    assert page.json()[0]["event_id"] != records[0]["event_id"]



def test_list_events_supports_search_and_source_type_filters(
    client, analyst_headers
):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    all_response = client.get(
        "/api/v1/events",
        headers=analyst_headers,
    )
    assert all_response.status_code == 200
    records = all_response.json()
    assert records

    target = records[0]

    searchable_fields = (
        "source_host",
        "event_category",
        "event_action",
        "username",
        "source_ip",
    )

    for field in searchable_fields:
        value = target["normalized_payload"].get(field)
        if value is None:
            continue

        field_response = client.get(
            "/api/v1/events",
            params={"search": str(value)},
            headers=analyst_headers,
        )

        assert field_response.status_code == 200
        assert any(
            record["event_id"] == target["event_id"]
            for record in field_response.json()
        ), f"Search failed for normalized field: {field}"

    filtered = client.get(
        "/api/v1/events",
        params={
            "search": target["event_id"],
            "source_type": target["source_type"],
        },
        headers=analyst_headers,
    )

    assert filtered.status_code == 200
    results = filtered.json()
    assert len(results) == 1
    assert results[0]["event_id"] == target["event_id"]

    by_source_type = client.get(
        "/api/v1/events",
        params={"source_type": target["source_type"]},
        headers=analyst_headers,
    )

    assert by_source_type.status_code == 200
    assert by_source_type.json()
    assert all(
        record["source_type"] == target["source_type"]
        for record in by_source_type.json()
    )

    by_severity = client.get(
        "/api/v1/events",
        params={"severity": "medium"},
        headers=analyst_headers,
    )

    assert by_severity.status_code == 200
    assert by_severity.json()
    assert all(
        record["normalized_payload"]["severity"] == "medium"
        for record in by_severity.json()
    )

    combined_filters = client.get(
        "/api/v1/events",
        params={
            "search": target["event_id"],
            "source_type": target["source_type"],
            "severity": "medium",
        },
        headers=analyst_headers,
    )

    assert combined_filters.status_code == 200
    assert len(combined_filters.json()) == 1
    assert combined_filters.json()[0]["event_id"] == target["event_id"]

    invalid_severity = client.get(
        "/api/v1/events",
        params={"severity": "urgent"},
        headers=analyst_headers,
    )
    assert invalid_severity.status_code == 422

    no_match = client.get(
        "/api/v1/events",
        params={"search": "definitely-not-a-real-event"},
        headers=analyst_headers,
    )

    assert no_match.status_code == 200
    assert no_match.json() == []



def test_event_count_matches_active_filters(client, analyst_headers):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    all_count = client.get(
        "/api/v1/events/count",
        headers=analyst_headers,
    )
    assert all_count.status_code == 200
    assert all_count.json()["total"] == len(events)

    records = client.get(
        "/api/v1/events",
        headers=analyst_headers,
    ).json()
    target = records[0]

    filtered_count = client.get(
        "/api/v1/events/count",
        params={
            "search": target["event_id"],
            "source_type": target["source_type"],
            "severity": target["normalized_payload"]["severity"],
        },
        headers=analyst_headers,
    )
    assert filtered_count.status_code == 200
    assert filtered_count.json()["total"] == 1

    no_match = client.get(
        "/api/v1/events/count",
        params={"search": "definitely-not-a-real-event"},
        headers=analyst_headers,
    )
    assert no_match.status_code == 200
    assert no_match.json()["total"] == 0

    invalid_severity = client.get(
        "/api/v1/events/count",
        params={"severity": "urgent"},
        headers=analyst_headers,
    )
    assert invalid_severity.status_code == 422

    unauthorized = client.get("/api/v1/events/count")
    assert unauthorized.status_code == 401


def test_export_events_returns_filtered_csv_without_raw_payload(
    client, analyst_headers
):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    records = client.get(
        "/api/v1/events",
        headers=analyst_headers,
    ).json()
    target = records[0]

    response = client.get(
        "/api/v1/events/export",
        params={
            "search": target["event_id"],
            "source_type": target["source_type"],
            "severity": target["normalized_payload"]["severity"],
        },
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]

    decoded = response.content.decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(decoded)))

    assert len(rows) == 1
    assert rows[0]["event_id"] == target["event_id"]
    assert rows[0]["source_type"] == target["source_type"]
    assert "normalized_payload" in rows[0]
    assert "raw_payload" not in rows[0]

    unauthorized = client.get("/api/v1/events/export")
    assert unauthorized.status_code == 401

    invalid_severity = client.get(
        "/api/v1/events/export",
        params={"severity": "urgent"},
        headers=analyst_headers,
    )
    assert invalid_severity.status_code == 422


def test_export_events_rejects_results_over_configured_limit(
    client, analyst_headers, monkeypatch
):
    import api.main as api_main

    events = make_failed_attempts()
    payload = [event.model_dump(mode="json") for event in events]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200
    assert len(events) > 1

    monkeypatch.setattr(api_main, "MAX_EVENT_EXPORT_RECORDS", 1)

    response = client.get(
        "/api/v1/events/export",
        headers=analyst_headers,
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "Export exceeds the maximum of 1 events. "
        "Apply filters to narrow the result."
    )


def test_get_event_detail_returns_raw_evidence(client, analyst_headers):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    event_id = events[0].event_id
    response = client.get(
        f"/api/v1/events/{event_id}",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    record = response.json()
    assert record["event_id"] == event_id
    assert event_id in record["raw_payload"]
    assert record["normalized_payload"]["event_id"] == event_id
    assert len(record["content_hash"]) == 64


def test_get_event_detail_requires_authentication(client):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    response = client.get(
        f"/api/v1/events/{events[0].event_id}",
    )

    assert response.status_code == 401


def test_get_event_detail_returns_404_for_unknown_event(
    client,
    analyst_headers,
):
    response = client.get(
        "/api/v1/events/nonexistent-event",
        headers=analyst_headers,
    )

    assert response.status_code == 404



def test_get_detection_detail_returns_linked_event_evidence(
    client,
    analyst_headers,
):
    events = make_failed_attempts()
    payload = [event.model_dump(mode="json") for event in events]

    ingestion = client.post("/api/v1/events", json={"events": payload}, headers=client.ingestion_headers)
    assert ingestion.status_code == 200

    detection_id = ingestion.json()["detections"][0]["detection_id"]

    response = client.get(
        f"/api/v1/detections/{detection_id}",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    result = response.json()

    assert result["detection_id"] == detection_id
    assert result["rule_id"] == "PHY-AUTH-001"
    assert len(result["events"]) == len(events)

    returned_ids = {event["event_id"] for event in result["events"]}
    expected_ids = {event.event_id for event in events}
    assert returned_ids == expected_ids

    for event in result["events"]:
        assert "raw_payload" not in event
        assert event["content_hash"]
        assert event["normalized_payload"]


def test_get_detection_detail_requires_authentication(client):
    response = client.get("/api/v1/detections/nonexistent-detection")

    assert response.status_code == 401


def test_get_detection_detail_returns_404_for_unknown_detection(
    client,
    analyst_headers,
):
    response = client.get(
        "/api/v1/detections/nonexistent-detection",
        headers=analyst_headers,
    )

    assert response.status_code == 404


def test_list_detections(client, analyst_headers):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    client.post("/api/v1/events", json={"events": events}, headers=client.ingestion_headers)

    response = client.get("/api/v1/detections", headers=analyst_headers)

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["rule_id"] == "PHY-AUTH-001"


def test_list_detections_with_severity_filter(client, analyst_headers):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    client.post("/api/v1/events", json={"events": events}, headers=client.ingestion_headers)

    response = client.get(
        "/api/v1/detections",
        params={"severity": "high"},
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["severity"] == "high"


def test_list_detections_rejects_invalid_severity(client, analyst_headers):
    response = client.get(
        "/api/v1/detections",
        params={"severity": "urgent"},
        headers=analyst_headers,
    )

    assert response.status_code == 422


def test_list_detections_supports_pagination(client, analyst_headers):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    client.post("/api/v1/events", json={"events": events}, headers=client.ingestion_headers)

    response = client.get(
        "/api/v1/detections",
        params={"limit": 1, "offset": 1},
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.json() == []


def test_list_incidents_returns_empty_list(client, analyst_headers):
    response = client.get("/api/v1/incidents", headers=analyst_headers)

    assert response.status_code == 200
    assert response.json() == []



def test_incident_statistics_returns_zero_counts_when_empty(
    client,
    analyst_headers,
):
    response = client.get(
        "/api/v1/incidents/statistics",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.json() == {
        "total": 0,
        "statuses": {
            "open": 0,
            "investigating": 0,
            "resolved": 0,
        },
        "severity": {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0,
        },
    }


def test_incident_statistics_counts_all_records(
    client,
    session_factory,
    analyst_headers,
):
    severities = ["info", "low", "medium", "high", "critical"]
    statuses = ["open", "investigating", "resolved"]
    now = datetime.now(timezone.utc)

    expected_severity = {severity: 0 for severity in severities}
    expected_status = {status: 0 for status in statuses}

    with session_factory() as session:
        records = []

        for index in range(60):
            severity = severities[index % len(severities)]
            status = statuses[index % len(statuses)]

            expected_severity[severity] += 1
            expected_status[status] += 1

            records.append(
                IncidentRecord(
                    incident_id=f"statistics-test-{index:03d}",
                    title=f"Statistics test incident {index}",
                    description="Incident used to test system-wide statistics.",
                    severity=severity,
                    source_host="statistics-test-host",
                    source_ip="192.0.2.10",
                    username="statistics-test",
                    correlation_basis="source_host",
                    first_seen=now,
                    last_seen=now,
                    detection_ids=[],
                    rule_ids=[],
                    event_ids=[],
                    status=status,
                )
            )

        session.add_all(records)
        session.commit()

    response = client.get(
        "/api/v1/incidents/statistics",
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.json() == {
        "total": 60,
        "statuses": expected_status,
        "severity": expected_severity,
    }


def test_incident_statistics_requires_authentication(client):
    response = client.get("/api/v1/incidents/statistics")

    assert response.status_code == 401


def test_list_incidents_supports_filters(client, analyst_headers):
    response = client.get(
        "/api/v1/incidents",
        params={
            "severity": "high",
            "status": "open",
            "limit": 10,
            "offset": 0,
        },
        headers=analyst_headers,
    )

    assert response.status_code == 200
    assert response.json() == []


def test_list_incidents_rejects_invalid_status(client, analyst_headers):
    response = client.get(
        "/api/v1/incidents",
        params={"status": "closed"},
        headers=analyst_headers,
    )

    assert response.status_code == 422


def test_list_endpoints_enforce_pagination_limits(client, analyst_headers):
    response = client.get(
        "/api/v1/detections",
        params={"limit": 201},
        headers=analyst_headers,
    )

    assert response.status_code == 422

def make_secondary_detection(events):
    """Generate a second detection for correlation tests."""
    from engine.models.detection import Detection

    return [
        Detection(
            rule_id="PHY-TEST-002",
            title="Test Suspicious Activity",
            description="Test-only detection for incident correlation.",
            severity="medium",
            source_host=None,
            source_ip=str(events[0].source_ip),
            username=events[0].username,
            first_seen=events[0].timestamp,
            last_seen=events[-1].timestamp,
            event_count=len(events),
            event_ids=[event.event_id for event in events],
        )
    ]


def test_ingestion_creates_and_returns_correlated_incident(session_factory):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[
                detect_brute_force,
                make_secondary_detection,
            ],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
            headers=test_client.ingestion_headers,
        )

        assert ingestion.status_code == 200

        result = ingestion.json()

        assert result["detection_count"] == 2
        assert result["incident_count"] == 1

        incident = result["incidents"][0]

        assert incident["severity"] == "high"
        assert incident["source_ip"] == "192.168.1.100"
        assert incident["username"] == "admin"
        assert incident["correlation_basis"] == "source_ip_and_username"
        assert set(incident["rule_ids"]) == {
            "PHY-AUTH-001",
            "PHY-TEST-002",
        }
        assert len(incident["detection_ids"]) == 2

        headers = make_analyst_headers(session_factory)
        retrieval = test_client.get(
            "/api/v1/incidents",
            headers=headers,
        )

        assert retrieval.status_code == 200
        assert len(retrieval.json()) == 1
        assert retrieval.json()[0]["incident_id"] == incident["incident_id"]
        assert retrieval.json()[0]["status"] == "open"


def test_list_incidents_filters_populated_results(session_factory):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[
                detect_brute_force,
                make_secondary_detection,
            ],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
            headers=test_client.ingestion_headers,
        )

        assert ingestion.status_code == 200
        assert ingestion.json()["incident_count"] == 1

        headers = make_analyst_headers(session_factory)

        high_open = test_client.get(
            "/api/v1/incidents",
            params={"severity": "high", "status": "open"},
            headers=headers,
        )

        assert high_open.status_code == 200
        assert len(high_open.json()) == 1

        critical_open = test_client.get(
            "/api/v1/incidents",
            params={"severity": "critical", "status": "open"},
            headers=headers,
        )

        assert critical_open.status_code == 200
        assert critical_open.json() == []

        high_resolved = test_client.get(
            "/api/v1/incidents",
            params={"severity": "high", "status": "resolved"},
            headers=headers,
        )

        assert high_resolved.status_code == 200
        assert high_resolved.json() == []




def test_get_incident_detail_returns_correlated_evidence_and_timeline(
    session_factory,
):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[
                detect_brute_force,
                make_secondary_detection,
            ],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
            headers=test_client.ingestion_headers,
        )

        assert ingestion.status_code == 200
        result = ingestion.json()
        assert result["incident_count"] == 1
        assert result["detection_count"] == 2

        incident_id = result["incidents"][0]["incident_id"]
        headers = make_analyst_headers(session_factory)

        response = test_client.get(
            f"/api/v1/incidents/{incident_id}",
            headers=headers,
        )

        assert response.status_code == 200

        detail = response.json()

        assert detail["incident"]["incident_id"] == incident_id
        assert len(detail["detections"]) == 2

        for detection in detail["detections"]:
            assert detection["detection_id"]
            assert detection["events"]

            for event in detection["events"]:
                assert event["event_id"]
                assert event["content_hash"]
                assert "raw_payload" not in event

        assert len(detail["timeline"]) == 1

        audit_event = detail["timeline"][0]
        assert audit_event["incident_id"] == incident_id
        assert audit_event["event_type"] == "incident_created"
        assert audit_event["actor_type"] == "system"

def test_get_incident_timeline_returns_creation_audit_event(session_factory):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[
                detect_brute_force,
                make_secondary_detection,
            ],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
            headers=test_client.ingestion_headers,
        )

        assert ingestion.status_code == 200
        incident_id = ingestion.json()["incidents"][0]["incident_id"]
        headers = make_analyst_headers(session_factory)

        response = test_client.get(
            f"/api/v1/incidents/{incident_id}/timeline",
            headers=headers,
        )

        assert response.status_code == 200

        timeline = response.json()

        assert len(timeline) == 1

        audit_event = timeline[0]

        assert audit_event["incident_id"] == incident_id
        assert audit_event["event_type"] == "incident_created"
        assert audit_event["actor_type"] == "system"
        assert audit_event["actor_id"] is None
        assert audit_event["details"]["severity"] == "high"
        assert len(audit_event["details"]["detection_ids"]) == 2


def test_get_incident_timeline_returns_404_for_unknown_incident(
    client,
    analyst_headers,
):
    response = client.get(
        "/api/v1/incidents/nonexistent-incident/timeline",
        headers=analyst_headers,
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Incident not found."



def test_get_incident_detail_returns_404_for_unknown_incident(
    client,
    analyst_headers,
):
    response = client.get(
        "/api/v1/incidents/nonexistent-incident",
        headers=analyst_headers,
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Incident not found."


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/v1/detections",
        "/api/v1/incidents",
        "/api/v1/incidents/nonexistent-incident",
        "/api/v1/incidents/nonexistent-incident/timeline",
    ],
)
def test_read_endpoints_reject_missing_token(client, endpoint):
    response = client.get(endpoint)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"



@pytest.mark.parametrize("role", ["admin", "analyst", "read_only"])
@pytest.mark.parametrize(
    "endpoint",
    ["/api/v1/detections", "/api/v1/incidents"],
)
def test_all_roles_can_access_read_endpoints(
    client,
    session_factory,
    role,
    endpoint,
):
    headers = make_analyst_headers(session_factory, role=role)

    response = client.get(endpoint, headers=headers)

    assert response.status_code == 200


def test_current_analyst_profile_with_valid_bearer_token(
    client,
    session_factory,
):
    from engine.auth.service import authenticate_analyst, create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "api.analyst",
            "Strong-Analyst-Password-123!",
            role="analyst",
        )

        analyst, token = authenticate_analyst(
            session,
            "api.analyst",
            "Strong-Analyst-Password-123!",
        )
        analyst_id = analyst.user_id
        session.commit()

    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 200

    result = response.json()

    assert result["user_id"] == analyst_id
    assert result["username"] == "api.analyst"
    assert result["role"] == "analyst"
    assert "password_hash" not in result


def test_current_analyst_profile_rejects_missing_token(client):
    response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_current_analyst_profile_rejects_invalid_token(client):
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_analyst_login_returns_bearer_token(client, session_factory):
    from engine.auth.service import create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "login.analyst",
            "Strong-Login-Password-123!",
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "LOGIN.ANALYST",
            "password": "Strong-Login-Password-123!",
        },
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"

    result = response.json()

    assert result["access_token"]
    assert result["token_type"] == "bearer"
    assert result["expires_at"]
    assert result["analyst"]["username"] == "login.analyst"
    assert result["analyst"]["role"] == "analyst"
    assert "password_hash" not in result
    assert "token_hash" not in result

    profile = client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": f"Bearer {result['access_token']}"
        },
    )

    assert profile.status_code == 200
    assert profile.json()["username"] == "login.analyst"


def test_analyst_login_rejects_invalid_credentials(client, session_factory):
    from engine.auth.service import create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "known.analyst",
            "Strong-Login-Password-123!",
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "known.analyst",
            "password": "Wrong-Password-123!",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password."


def test_analyst_login_rejects_unknown_username(client):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "unknown.analyst",
            "password": "Strong-Login-Password-123!",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password."



def test_analyst_login_throttles_repeated_failures_for_ip_username_pair(client):
    payload = {
        "username": "throttle.analyst",
        "password": "Wrong-Password-123!",
    }

    for _ in range(5):
        response = client.post("/api/v1/auth/login", json=payload)
        assert response.status_code == 401

    response = client.post("/api/v1/auth/login", json=payload)

    assert response.status_code == 429
    assert response.json()["detail"] == (
        "Too many failed login attempts. Try again later."
    )
    assert int(response.headers["retry-after"]) > 0


def test_analyst_login_throttles_failures_across_usernames_for_ip(client):
    for index in range(10):
        response = client.post(
            "/api/v1/auth/login",
            json={
                "username": f"missing.user.{index}",
                "password": "Wrong-Password-123!",
            },
        )
        assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "another.missing.user",
            "password": "Wrong-Password-123!",
        },
    )

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0


def test_successful_login_resets_ip_username_failure_counter(
    client, session_factory
):
    from engine.auth.service import create_analyst

    username = "reset.analyst"
    password = "Strong-Login-Password-123!"

    with session_factory() as session:
        create_analyst(session, username, password)
        session.commit()

    payload = {
        "username": username,
        "password": "Wrong-Password-123!",
    }

    for _ in range(4):
        response = client.post("/api/v1/auth/login", json=payload)
        assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code == 200

    for _ in range(5):
        response = client.post("/api/v1/auth/login", json=payload)
        assert response.status_code == 401

    response = client.post("/api/v1/auth/login", json=payload)

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0



def test_analyst_password_change_revokes_all_sessions(client, session_factory):
    from engine.auth.service import authenticate_analyst, create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "password.change",
            "Strong-Original-Password-123!",
        )
        _, token_one = authenticate_analyst(
            session, "password.change", "Strong-Original-Password-123!"
        )
        _, token_two = authenticate_analyst(
            session, "password.change", "Strong-Original-Password-123!"
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token_one}"},
        json={
            "current_password": "Strong-Original-Password-123!",
            "new_password": "Strong-New-Password-456!",
        },
    )

    assert response.status_code == 200
    assert response.json()["message"] == (
        "Password changed successfully. 2 active session(s) revoked. "
        "Please log in again."
    )

    for token in (token_one, token_two):
        profile = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert profile.status_code == 401

    old_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "password.change",
            "password": "Strong-Original-Password-123!",
        },
    )
    assert old_login.status_code == 401

    new_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "password.change",
            "password": "Strong-New-Password-456!",
        },
    )
    assert new_login.status_code == 200


def test_analyst_password_change_rejects_wrong_current_password(
    client, session_factory
):
    from engine.auth.service import authenticate_analyst, create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "password.wrong",
            "Strong-Original-Password-123!",
        )
        _, token = authenticate_analyst(
            session, "password.wrong", "Strong-Original-Password-123!"
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": "Incorrect-Current-Password!",
            "new_password": "Strong-New-Password-456!",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Current password is incorrect."

    profile = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert profile.status_code == 200

    login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "password.wrong",
            "password": "Strong-Original-Password-123!",
        },
    )
    assert login.status_code == 200


def test_analyst_password_change_rejects_short_new_password(
    client, session_factory
):
    from engine.auth.service import authenticate_analyst, create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "password.short",
            "Strong-Original-Password-123!",
        )
        _, token = authenticate_analyst(
            session, "password.short", "Strong-Original-Password-123!"
        )
        session.commit()

    response = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": "Strong-Original-Password-123!",
            "new_password": "TooShort!",
        },
    )

    assert response.status_code == 422

    profile = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert profile.status_code == 200

    login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "password.short",
            "password": "Strong-Original-Password-123!",
        },
    )
    assert login.status_code == 200


def test_analyst_password_change_rejects_missing_token(client):
    response = client.post(
        "/api/v1/auth/change-password",
        json={
            "current_password": "Strong-Original-Password-123!",
            "new_password": "Strong-New-Password-456!",
        },
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_analyst_logout_revokes_session(client, session_factory):
    from engine.auth.service import authenticate_analyst, create_analyst

    with session_factory() as session:
        create_analyst(
            session,
            "logout.analyst",
            "Strong-Logout-Password-123!",
        )

        _, token = authenticate_analyst(
            session,
            "logout.analyst",
            "Strong-Logout-Password-123!",
        )
        session.commit()

    headers = {"Authorization": f"Bearer {token}"}

    profile_before = client.get("/api/v1/auth/me", headers=headers)
    assert profile_before.status_code == 200

    logout_response = client.post(
        "/api/v1/auth/logout",
        headers=headers,
    )

    assert logout_response.status_code == 200
    assert logout_response.json() == {
        "message": "Logged out successfully."
    }

    profile_after = client.get("/api/v1/auth/me", headers=headers)
    assert profile_after.status_code == 401


def test_analyst_logout_rejects_missing_token(client):
    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_analyst_logout_rejects_invalid_token(client):
    response = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "endpoint,method",
    [
        ("/api/v1/admin/analysts", "get"),
        ("/api/v1/admin/analysts", "post"),
        ("/api/v1/admin/analysts/nonexistent-user", "patch"),
    ],
)
@pytest.mark.parametrize("role", ["analyst", "read_only"])
def test_admin_analyst_routes_reject_non_admin_roles(
    client,
    session_factory,
    endpoint,
    method,
    role,
):
    headers = make_analyst_headers(session_factory, role=role)

    request = getattr(client, method)

    if method == "get":
        response = request(endpoint, headers=headers)
    elif method == "post":
        response = request(
            endpoint,
            headers=headers,
            json={
                "username": "new.analyst",
                "password": "Strong-Password-123!",
            },
        )
    else:
        response = request(
            endpoint,
            headers=headers,
            json={},
        )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "endpoint,method",
    [
        ("/api/v1/admin/analysts", "get"),
        ("/api/v1/admin/analysts", "post"),
        ("/api/v1/admin/analysts/nonexistent-user", "patch"),
    ],
)
def test_admin_analyst_routes_reject_missing_token(
    client,
    endpoint,
    method,
):
    response = getattr(client, method)(endpoint)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_admin_can_create_analyst_account(client, session_factory):
    headers = make_analyst_headers(
        session_factory,
        username="account.admin",
        role="admin",
    )

    response = client.post(
        "/api/v1/admin/analysts",
        headers=headers,
        json={
            "username": "new.analyst",
            "password": "Strong-New-Password-123!",
            "role": "analyst",
        },
    )

    assert response.status_code == 201

    result = response.json()
    assert result["username"] == "new.analyst"
    assert result["role"] == "analyst"
    assert result["enabled"] is True
    assert "password_hash" not in result


def test_admin_cannot_create_duplicate_analyst(client, session_factory):
    headers = make_analyst_headers(
        session_factory,
        username="duplicate.admin",
        role="admin",
    )

    payload = {
        "username": "duplicate.user",
        "password": "Strong-New-Password-123!",
        "role": "analyst",
    }

    first = client.post(
        "/api/v1/admin/analysts",
        headers=headers,
        json=payload,
    )
    second = client.post(
        "/api/v1/admin/analysts",
        headers=headers,
        json=payload,
    )

    assert first.status_code == 201
    assert second.status_code == 409


def test_admin_can_list_analyst_accounts(client, session_factory):
    headers = make_analyst_headers(
        session_factory,
        username="list.admin",
        role="admin",
    )

    make_analyst_headers(
        session_factory,
        username="list.zebra",
        role="analyst",
    )
    make_analyst_headers(
        session_factory,
        username="list.alpha",
        role="read_only",
    )

    response = client.get(
        "/api/v1/admin/analysts",
        headers=headers,
    )

    assert response.status_code == 200

    accounts = response.json()
    usernames = [account["username"] for account in accounts]

    assert usernames == sorted(usernames)
    assert {"list.admin", "list.zebra", "list.alpha"}.issubset(usernames)
    assert all("password_hash" not in account for account in accounts)


def test_admin_can_update_analyst_role_and_revoke_sessions(
    client,
    session_factory,
):
    from engine.auth.service import authenticate_analyst, create_analyst

    admin_headers = make_analyst_headers(
        session_factory,
        username="update.admin",
        role="admin",
    )

    with session_factory() as session:
        create_analyst(
            session,
            "update.target",
            "Strong-Target-Password-123!",
            role="analyst",
        )
        target, token = authenticate_analyst(
            session,
            "update.target",
            "Strong-Target-Password-123!",
        )
        target_id = target.user_id
        session.commit()

    target_headers = {"Authorization": f"Bearer {token}"}

    before = client.get("/api/v1/auth/me", headers=target_headers)
    assert before.status_code == 200

    response = client.patch(
        f"/api/v1/admin/analysts/{target_id}",
        headers=admin_headers,
        json={"role": "read_only"},
    )

    assert response.status_code == 200
    assert response.json()["role"] == "read_only"

    after = client.get("/api/v1/auth/me", headers=target_headers)
    assert after.status_code == 401


def test_admin_cannot_disable_last_admin(client, session_factory):
    admin_headers = make_analyst_headers(
        session_factory,
        username="last.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.auth.service import list_analysts

        admin = next(
            user for user in list_analysts(session)
            if user.username == "last.admin"
        )
        admin_id = admin.user_id

    response = client.patch(
        f"/api/v1/admin/analysts/{admin_id}",
        headers=admin_headers,
        json={"enabled": False},
    )

    assert response.status_code == 409


def test_admin_cannot_demote_own_account(client, session_factory):
    admin_headers = make_analyst_headers(
        session_factory,
        username="self.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.auth.service import list_analysts

        admin = next(
            user for user in list_analysts(session)
            if user.username == "self.admin"
        )
        admin_id = admin.user_id

    response = client.patch(
        f"/api/v1/admin/analysts/{admin_id}",
        headers=admin_headers,
        json={"role": "analyst"},
    )

    assert response.status_code == 409


def test_admin_update_rejects_unknown_account(client, session_factory):
    admin_headers = make_analyst_headers(
        session_factory,
        username="unknown.admin",
        role="admin",
    )

    response = client.patch(
        "/api/v1/admin/analysts/does-not-exist",
        headers=admin_headers,
        json={"enabled": False},
    )

    assert response.status_code == 404


def test_admin_update_rejects_empty_payload(client, session_factory):
    admin_headers = make_analyst_headers(
        session_factory,
        username="empty.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.auth.service import list_analysts

        admin = next(
            user for user in list_analysts(session)
            if user.username == "empty.admin"
        )
        admin_id = admin.user_id

    response = client.patch(
        f"/api/v1/admin/analysts/{admin_id}",
        headers=admin_headers,
        json={},
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {"enabled": None},
        {"role": None},
    ],
)
def test_admin_update_rejects_null_fields(
    client,
    session_factory,
    payload,
):
    admin_headers = make_analyst_headers(
        session_factory,
        username="null.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.auth.service import list_analysts

        admin = next(
            user for user in list_analysts(session)
            if user.username == "null.admin"
        )
        admin_id = admin.user_id

    response = client.patch(
        f"/api/v1/admin/analysts/{admin_id}",
        headers=admin_headers,
        json=payload,
    )

    assert response.status_code == 422
    assert response.json()["detail"] == "Update fields cannot be null."



def test_successful_login_creates_security_audit_event(client, session_factory):
    from engine.auth.service import create_analyst

    password = "Strong-Login-Password-123!"

    with session_factory() as session:
        analyst = create_analyst(
            session, "audit.login", password
        )
        analyst_id = analyst.user_id
        session.commit()

    response = client.post(
        "/api/v1/auth/login",
        json={"username": "audit.login", "password": password},
    )

    assert response.status_code == 200

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "login_succeeded"
    assert events[0].actor_user_id == analyst_id
    assert events[0].target_user_id == analyst_id
    assert events[0].details == {}
    assert response.json()["access_token"] not in str(events[0].details)


def test_failed_login_does_not_create_security_audit_event(
    client, session_factory
):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "missing.audit.user",
            "password": "Wrong-Password-123!",
        },
    )

    assert response.status_code == 401
    assert get_security_audit_events(session_factory) == []


def test_successful_logout_creates_security_audit_event(
    client, session_factory
):
    headers = make_analyst_headers(
        session_factory,
        username="audit.logout",
        role="analyst",
    )

    with session_factory() as session:
        from engine.database.models import AnalystUser

        analyst = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "audit.logout"
            )
        )
        analyst_id = analyst.user_id

    response = client.post("/api/v1/auth/logout", headers=headers)

    assert response.status_code == 200

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "logout_succeeded"
    assert events[0].actor_user_id == analyst_id
    assert events[0].target_user_id == analyst_id


def test_successful_password_change_creates_security_audit_event(
    client, session_factory
):
    from engine.auth.service import authenticate_analyst, create_analyst

    old_password = "Strong-Original-Password-123!"
    new_password = "Strong-New-Password-456!"

    with session_factory() as session:
        create_analyst(session, "audit.password", old_password)
        analyst, token = authenticate_analyst(
            session, "audit.password", old_password
        )
        analyst_id = analyst.user_id
        session.commit()

    response = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": old_password,
            "new_password": new_password,
        },
    )

    assert response.status_code == 200

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "password_changed"
    assert events[0].actor_user_id == analyst_id
    assert events[0].target_user_id == analyst_id
    assert events[0].details == {"sessions_revoked": 1}
    assert old_password not in str(events[0].details)
    assert new_password not in str(events[0].details)


def test_admin_account_creation_creates_security_audit_event(
    client, session_factory
):
    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.create.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.database.models import AnalystUser

        admin = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "audit.create.admin"
            )
        )
        admin_id = admin.user_id

    response = client.post(
        "/api/v1/admin/analysts",
        headers=admin_headers,
        json={
            "username": "audit.created.user",
            "password": "Strong-Created-Password-123!",
            "role": "analyst",
        },
    )

    assert response.status_code == 201
    target_id = response.json()["user_id"]

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "analyst_created"
    assert events[0].actor_user_id == admin_id
    assert events[0].target_user_id == target_id
    assert events[0].details == {"role": "analyst"}


def test_admin_role_and_enabled_changes_create_separate_audit_events(
    client, session_factory
):
    from engine.auth.service import create_analyst

    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.update.admin",
        role="admin",
    )

    with session_factory() as session:
        from engine.database.models import AnalystUser

        admin = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "audit.update.admin"
            )
        )
        admin_id = admin.user_id

        target = create_analyst(
            session,
            "audit.update.target",
            "Strong-Target-Password-123!",
            role="analyst",
        )
        target_id = target.user_id
        session.commit()

    response = client.patch(
        f"/api/v1/admin/analysts/{target_id}",
        headers=admin_headers,
        json={"role": "read_only", "enabled": False},
    )

    assert response.status_code == 200
    assert response.json()["role"] == "read_only"
    assert response.json()["enabled"] is False

    events = get_security_audit_events(session_factory)
    assert [event.action for event in events] == [
        "analyst_role_changed",
        "analyst_disabled",
    ]
    assert all(event.actor_user_id == admin_id for event in events)
    assert all(event.target_user_id == target_id for event in events)
    assert events[0].details == {
        "previous_role": "analyst",
        "new_role": "read_only",
    }
    assert events[1].details == {}


def test_admin_enable_and_noop_update_audit_behaviour(
    client, session_factory
):
    from engine.auth.service import create_analyst

    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.enable.admin",
        role="admin",
    )

    with session_factory() as session:
        target = create_analyst(
            session,
            "audit.enable.target",
            "Strong-Target-Password-123!",
            role="analyst",
        )
        target_id = target.user_id
        target.enabled = False
        session.commit()

    enabled_response = client.patch(
        f"/api/v1/admin/analysts/{target_id}",
        headers=admin_headers,
        json={"enabled": True},
    )

    assert enabled_response.status_code == 200
    assert enabled_response.json()["enabled"] is True

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "analyst_enabled"
    assert events[0].target_user_id == target_id

    noop_response = client.patch(
        f"/api/v1/admin/analysts/{target_id}",
        headers=admin_headers,
        json={"enabled": True, "role": "analyst"},
    )

    assert noop_response.status_code == 200
    assert len(get_security_audit_events(session_factory)) == 1


def test_admin_creation_rolls_back_when_audit_insert_fails(
    session_factory,
):
    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.rollback.admin",
        role="admin",
    )

    engine = session_factory.kw["bind"]
    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_analyst_created_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'analyst_created'
            BEGIN
                SELECT RAISE(ABORT, 'simulated audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.post(
            "/api/v1/admin/analysts",
            headers=admin_headers,
            json={
                "username": "audit.rollback.target",
                "password": "Strong-Rollback-Password-123!",
                "role": "analyst",
            },
        )

    assert response.status_code == 500

    with session_factory() as session:
        from engine.database.models import AnalystUser

        created = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "audit.rollback.target"
            )
        )
        assert created is None

    assert get_security_audit_events(session_factory) == []



@pytest.mark.parametrize(
    ("action", "details"),
    [
        ("login_succeeded", None),
        ("logout_succeeded", {}),
        ("password_changed", {"sessions_revoked": 2}),
        ("analyst_created", {"role": "analyst"}),
        (
            "analyst_role_changed",
            {"previous_role": "analyst", "new_role": "admin"},
        ),
        ("analyst_enabled", None),
        ("analyst_disabled", {}),
    ],
)
def test_security_audit_helper_accepts_approved_actions(
    session_factory, action, details
):
    with session_factory() as session:
        _record_security_audit(
            session,
            actor_user_id=None,
            target_user_id=None,
            action=action,
            details=details,
        )

        event = next(iter(session.new))
        assert event.action == action
        assert event.details == (details or {})
        assert event.outcome == "success"


def test_security_audit_helper_builds_valid_chain_for_multiple_events(
    session_factory,
):
    from engine.database.audit_integrity import (
        AUDIT_CHAIN_GENESIS_HASH,
        verify_security_audit_chain,
    )

    with session_factory() as session:
        _record_security_audit(
            session,
            actor_user_id=None,
            target_user_id=None,
            action="login_succeeded",
        )
        _record_security_audit(
            session,
            actor_user_id=None,
            target_user_id=None,
            action="logout_succeeded",
            details={},
        )
        session.commit()

    events = get_security_audit_events(session_factory)

    assert len(events) == 2
    assert events[0].previous_integrity_hash == AUDIT_CHAIN_GENESIS_HASH
    assert events[1].previous_integrity_hash == events[0].integrity_hash
    assert events[0].integrity_hash != events[1].integrity_hash
    assert verify_security_audit_chain(events) == 2


def test_admin_can_verify_valid_security_audit_chain(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="audit.verify.admin",
        role="admin",
    )

    with session_factory() as session:
        _record_security_audit(
            session,
            actor_user_id=None,
            target_user_id=None,
            action="login_succeeded",
        )
        session.commit()

    response = client.get(
        "/api/v1/admin/security-audit/integrity",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json() == {
        "valid": True,
        "verified_count": 1,
    }
    assert len(get_security_audit_events(session_factory)) == 1


def test_admin_can_verify_empty_security_audit_chain(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="audit.empty.admin",
        role="admin",
    )

    response = client.get(
        "/api/v1/admin/security-audit/integrity",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json() == {
        "valid": True,
        "verified_count": 0,
    }
    assert get_security_audit_events(session_factory) == []


def test_security_audit_integrity_endpoint_rejects_tampered_chain(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="audit.tamper.admin",
        role="admin",
    )

    with session_factory() as session:
        _record_security_audit(
            session,
            actor_user_id=None,
            target_user_id=None,
            action="login_succeeded",
        )
        session.commit()

    with session_factory() as session:
        connection = session.connection()
        connection.exec_driver_sql(
            "DROP TRIGGER IF EXISTS trg_security_audit_events_no_update"
        )
        connection.exec_driver_sql(
            """
            UPDATE security_audit_events
            SET details = '{"tampered": true}'
            WHERE id = 1
            """
        )
        session.commit()

    response = client.get(
        "/api/v1/admin/security-audit/integrity",
        headers=headers,
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Stored security audit log failed integrity verification."
    }
    assert len(get_security_audit_events(session_factory)) == 1


def test_security_audit_integrity_endpoint_requires_authentication(client):
    response = client.get("/api/v1/admin/security-audit/integrity")

    assert response.status_code == 401


@pytest.mark.parametrize("role", ["analyst", "read_only"])
def test_security_audit_integrity_endpoint_requires_admin_role(
    client,
    session_factory,
    role,
):
    headers = make_analyst_headers(
        session_factory,
        username=f"audit.verify.{role}",
        role=role,
    )

    response = client.get(
        "/api/v1/admin/security-audit/integrity",
        headers=headers,
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    ("action", "details"),
    [
        ("unknown_action", {}),
        ("login_succeeded", {"username": "someone"}),
        ("logout_succeeded", {"token": "secret"}),
        ("password_changed", {}),
        ("password_changed", {"sessions_revoked": True}),
        ("password_changed", {"sessions_revoked": -1}),
        ("analyst_created", {"role": "superuser"}),
        ("analyst_role_changed", {
            "previous_role": "analyst",
            "new_role": "superuser",
        }),
        ("analyst_enabled", []),
    ],
)
def test_security_audit_helper_rejects_invalid_actions_or_details(
    session_factory, action, details
):
    with session_factory() as session:
        with pytest.raises(ValueError):
            _record_security_audit(
                session,
                actor_user_id=None,
                target_user_id=None,
                action=action,
                details=details,
            )

        assert len(session.new) == 0


def test_detection_rules_require_authentication_and_are_visible_to_all_roles(
    client,
    session_factory,
):
    from engine.detectors.catalogue import DETECTION_RULES

    assert client.get("/api/v1/detection-rules").status_code == 401

    for username, role in (
        ("rules.admin", "admin"),
        ("rules.analyst", "analyst"),
        ("rules.reader", "read_only"),
    ):
        headers = make_analyst_headers(
            session_factory,
            username=username,
            role=role,
        )
        response = client.get(
            "/api/v1/detection-rules",
            headers=headers,
        )

        assert response.status_code == 200
        rules = response.json()
        assert len(rules) == len(DETECTION_RULES)
        assert all(rule["enabled"] is True for rule in rules)


def test_admin_can_disable_detection_rule_and_change_is_audited(
    client,
    session_factory,
):
    from engine.database.models import DetectionRuleSetting

    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )
    rule_id = "PHY-LINUX-SUDO-001"

    response = client.patch(
        f"/api/v1/admin/detection-rules/{rule_id}",
        headers=headers,
        json={"enabled": False},
    )

    assert response.status_code == 200
    assert response.json()["enabled"] is False

    listed = client.get(
        "/api/v1/detection-rules",
        headers=headers,
    )
    assert listed.status_code == 200
    assert next(
        rule for rule in listed.json() if rule["rule_id"] == rule_id
    )["enabled"] is False

    with session_factory() as session:
        setting = session.get(DetectionRuleSetting, rule_id)
        assert setting is not None
        assert setting.enabled is False

    audit_events = get_security_audit_events(session_factory)
    rule_audits = [
        event for event in audit_events
        if event.action == "detection_rule_updated"
    ]

    assert len(rule_audits) == 1
    assert rule_audits[0].target_user_id is None
    assert rule_audits[0].details == {
        "rule_id": rule_id,
        "previous_enabled": True,
        "new_enabled": False,
        "previous_threshold": 5,
        "new_threshold": 5,
        "previous_window_seconds": 300,
        "new_window_seconds": 300,
    }


def test_non_admin_cannot_update_detection_rules(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.analyst",
        role="analyst",
    )

    response = client.patch(
        "/api/v1/admin/detection-rules/PHY-AUTH-001",
        headers=headers,
        json={"enabled": False},
    )

    assert response.status_code == 403


def test_admin_cannot_update_unknown_detection_rule(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )

    response = client.patch(
        "/api/v1/admin/detection-rules/PHY-UNKNOWN-999",
        headers=headers,
        json={"enabled": False},
    )

    assert response.status_code == 404


def test_detection_rule_no_op_update_does_not_create_audit_event(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )

    before = len(get_security_audit_events(session_factory))

    response = client.patch(
        "/api/v1/admin/detection-rules/PHY-AUTH-001",
        headers=headers,
        json={"enabled": True},
    )

    assert response.status_code == 200
    assert response.json()["enabled"] is True
    assert len(get_security_audit_events(session_factory)) == before



def test_admin_can_update_detection_rule_threshold_and_window(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )

    response = client.patch(
        "/api/v1/admin/detection-rules/PHY-AUTH-001",
        headers=headers,
        json={"threshold": 3},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["threshold"] == 3
    assert data["window_seconds"] == 300
    assert data["default_threshold"] == 5
    assert data["default_window_seconds"] == 300

    response = client.patch(
        "/api/v1/admin/detection-rules/PHY-AUTH-001",
        headers=headers,
        json={"window_seconds": 600},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["threshold"] == 3
    assert data["window_seconds"] == 600

    audits = [
        event for event in get_security_audit_events(session_factory)
        if event.action == "detection_rule_updated"
    ]
    assert len(audits) == 2
    assert audits[0].details["previous_threshold"] == 5
    assert audits[0].details["new_threshold"] == 3
    assert audits[0].details["previous_window_seconds"] == 300
    assert audits[0].details["new_window_seconds"] == 300
    assert audits[1].details["previous_threshold"] == 3
    assert audits[1].details["new_threshold"] == 3
    assert audits[1].details["previous_window_seconds"] == 300
    assert audits[1].details["new_window_seconds"] == 600


def test_admin_can_reset_detection_rule_parameters_to_defaults(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )
    endpoint = "/api/v1/admin/detection-rules/PHY-AUTH-001"

    configured = client.patch(
        endpoint,
        headers=headers,
        json={"threshold": 3, "window_seconds": 600},
    )
    assert configured.status_code == 200

    reset = client.patch(
        endpoint,
        headers=headers,
        json={"threshold": None, "window_seconds": None},
    )

    assert reset.status_code == 200
    assert reset.json()["threshold"] == 5
    assert reset.json()["window_seconds"] == 300


def test_detection_rule_parameters_reject_invalid_or_unsupported_updates(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.admin",
        role="admin",
    )

    endpoint = "/api/v1/admin/detection-rules/PHY-AUTH-001"
    for payload in (
        {},
        {"enabled": None},
        {"threshold": 1},
        {"threshold": 1001},
        {"window_seconds": 0},
        {"window_seconds": 86401},
    ):
        response = client.patch(
            endpoint,
            headers=headers,
            json=payload,
        )
        assert response.status_code == 422, payload

    windows_response = client.patch(
        "/api/v1/admin/detection-rules/PHY-WIN-LOG-001",
        headers=headers,
        json={"threshold": 3},
    )
    assert windows_response.status_code == 422


def test_detection_rule_list_exposes_effective_default_parameters(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="rules.reader",
        role="read_only",
    )

    response = client.get(
        "/api/v1/detection-rules",
        headers=headers,
    )

    assert response.status_code == 200
    rules = {
        rule["rule_id"]: rule
        for rule in response.json()
    }
    assert rules["PHY-AUTH-001"]["threshold"] == 5
    assert rules["PHY-AUTH-001"]["window_seconds"] == 300
    assert rules["PHY-LINUX-SUDO-001"]["threshold"] == 5
    assert rules["PHY-LINUX-SUDO-001"]["window_seconds"] == 300
    assert rules["PHY-WIN-LOG-001"]["threshold"] is None
    assert rules["PHY-WIN-LOG-001"]["window_seconds"] is None


def test_login_rolls_back_when_audit_insert_fails(session_factory):
    from engine.auth.service import create_analyst
    from engine.database.models import AnalystSession, AnalystUser

    password = "Strong-Login-Rollback-Password-123!"

    with session_factory() as session:
        analyst = create_analyst(
            session,
            "audit.login.rollback",
            password,
        )
        analyst_id = analyst.user_id
        session.commit()

    engine = session_factory.kw["bind"]

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_login_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'login_succeeded'
            BEGIN
                SELECT RAISE(ABORT, 'simulated login audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.post(
            "/api/v1/auth/login",
            json={
                "username": "audit.login.rollback",
                "password": password,
            },
        )

    assert response.status_code == 500

    with session_factory() as session:
        analyst = session.get(AnalystUser, analyst_id)
        sessions = session.scalars(
            select(AnalystSession).where(
                AnalystSession.user_id == analyst_id
            )
        ).all()

        assert analyst.last_login_at is None
        assert sessions == []

    assert get_security_audit_events(session_factory) == []


def test_logout_rolls_back_when_audit_insert_fails(session_factory):
    from engine.database.models import AnalystSession, AnalystUser

    headers = make_analyst_headers(
        session_factory,
        username="audit.logout.rollback",
        role="analyst",
    )

    with session_factory() as session:
        analyst = session.scalar(
            select(AnalystUser).where(
                AnalystUser.username == "audit.logout.rollback"
            )
        )
        analyst_id = analyst.user_id

        analyst_session = session.scalar(
            select(AnalystSession).where(
                AnalystSession.user_id == analyst_id
            )
        )
        token_hash = analyst_session.token_hash

    engine = session_factory.kw["bind"]

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_logout_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'logout_succeeded'
            BEGIN
                SELECT RAISE(ABORT, 'simulated logout audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.post(
            "/api/v1/auth/logout",
            headers=headers,
        )

    assert response.status_code == 500

    with session_factory() as session:
        analyst_session = session.get(AnalystSession, token_hash)
        assert analyst_session is not None
        assert analyst_session.revoked_at is None

    assert get_security_audit_events(session_factory) == []


def test_password_change_rolls_back_when_audit_insert_fails(
    session_factory,
):
    from engine.auth.service import authenticate_analyst, create_analyst
    from engine.database.models import AnalystSession, AnalystUser

    old_password = "Strong-Original-Rollback-Password-123!"
    new_password = "Strong-New-Rollback-Password-456!"

    with session_factory() as session:
        create_analyst(
            session,
            "audit.password.rollback",
            old_password,
        )
        analyst, token = authenticate_analyst(
            session,
            "audit.password.rollback",
            old_password,
        )
        analyst_id = analyst.user_id
        original_password_hash = analyst.password_hash
        session.commit()

    engine = session_factory.kw["bind"]

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_password_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'password_changed'
            BEGIN
                SELECT RAISE(ABORT, 'simulated password audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "current_password": old_password,
                "new_password": new_password,
            },
        )

    assert response.status_code == 500

    with session_factory() as session:
        analyst = session.get(AnalystUser, analyst_id)
        sessions = session.scalars(
            select(AnalystSession).where(
                AnalystSession.user_id == analyst_id
            )
        ).all()

        assert analyst.password_hash == original_password_hash
        assert len(sessions) == 1
        assert sessions[0].revoked_at is None

    assert get_security_audit_events(session_factory) == []


def test_analyst_update_rolls_back_when_second_audit_insert_fails(
    session_factory,
):
    from engine.auth.service import create_analyst
    from engine.database.models import AnalystUser

    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.update.rollback.admin",
        role="admin",
    )

    target_password = "Strong-Update-Rollback-Password-123!"

    with session_factory() as session:
        target = create_analyst(
            session,
            "audit.update.rollback.target",
            target_password,
            role="analyst",
        )
        target_id = target.user_id
        session.commit()

    engine = session_factory.kw["bind"]

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_analyst_disable_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'analyst_disabled'
            BEGIN
                SELECT RAISE(ABORT, 'simulated disable audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.patch(
            f"/api/v1/admin/analysts/{target_id}",
            headers=admin_headers,
            json={"role": "read_only", "enabled": False},
        )

    assert response.status_code == 500

    with session_factory() as session:
        target = session.get(AnalystUser, target_id)
        assert target.role == "analyst"
        assert target.enabled is True

    assert get_security_audit_events(session_factory) == []


def test_detection_rule_update_rolls_back_when_audit_insert_fails(
    session_factory,
):
    from engine.database.models import DetectionRuleSetting

    admin_headers = make_analyst_headers(
        session_factory,
        username="audit.rule.rollback.admin",
        role="admin",
    )

    rule_id = "PHY-LINUX-SUDO-001"
    engine = session_factory.kw["bind"]

    with engine.begin() as connection:
        connection.exec_driver_sql("""
            CREATE TRIGGER test_block_detection_rule_audit
            BEFORE INSERT ON security_audit_events
            WHEN NEW.action = 'detection_rule_updated'
            BEGIN
                SELECT RAISE(ABORT, 'simulated detection rule audit failure');
            END
        """)

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    with TestClient(app, raise_server_exceptions=False) as test_client:
        response = test_client.patch(
            f"/api/v1/admin/detection-rules/{rule_id}",
            headers=admin_headers,
            json={"enabled": False},
        )

    assert response.status_code == 500

    with session_factory() as session:
        setting = session.get(DetectionRuleSetting, rule_id)
        assert setting is None

    assert get_security_audit_events(session_factory) == []


@pytest.mark.parametrize(
    "route",
    ["list", "export", "detail", "detection"],
)
def test_event_evidence_routes_reject_tampered_raw_payload(
    client,
    session_factory,
    analyst_headers,
    route,
):
    events = make_failed_attempts()
    payload = [event.model_dump(mode="json") for event in events]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
        headers=client.ingestion_headers,
    )
    assert ingestion.status_code == 200

    event_id = events[0].event_id
    detection_id = ingestion.json()["detections"][0]["detection_id"]

    with session_factory() as session:
        session.execute(
            update(EventRecord)
            .where(EventRecord.event_id == event_id)
            .values(raw_payload="TAMPERED RAW EVIDENCE")
        )
        session.commit()

    routes = {
        "list": ("/api/v1/events", {}),
        "export": ("/api/v1/events/export", {}),
        "detail": (f"/api/v1/events/{event_id}", {}),
        "detection": (
            f"/api/v1/detections/{detection_id}",
            {},
        ),
    }

    endpoint, params = routes[route]
    response = client.get(
        endpoint,
        params=params,
        headers=analyst_headers,
    )

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Stored event evidence failed integrity verification."
    )


def test_incident_detail_rejects_tampered_raw_event_evidence(
    session_factory,
):
    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[
                detect_brute_force,
                make_secondary_detection,
            ],
        ),
        session_factory=session_factory,
    )

    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
    )

    events = make_failed_attempts()
    payload = [event.model_dump(mode="json") for event in events]

    with TestClient(app) as test_client:
        test_client.ingestion_headers = make_ingestion_headers(session_factory)
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": payload},
            headers=test_client.ingestion_headers,
        )
        assert ingestion.status_code == 200

        incident_id = ingestion.json()["incidents"][0]["incident_id"]
        event_id = events[0].event_id
        headers = make_analyst_headers(session_factory)

        with session_factory() as session:
            session.execute(
                update(EventRecord)
                .where(EventRecord.event_id == event_id)
                .values(raw_payload="TAMPERED RAW EVIDENCE")
            )
            session.commit()

        response = test_client.get(
            f"/api/v1/incidents/{incident_id}",
            headers=headers,
        )

        assert response.status_code == 500
        assert response.json()["detail"] == (
            "Stored event evidence failed integrity verification."
        )


def _wazuh_connector_payload(name="Test Wazuh"):
    return {
        "name": name,
        "connector_type": "wazuh_jsonl",
        "enabled": False,
        "configuration": {
            "jsonl_path": "/var/log/wazuh/alerts.json",
            "manager_name": "test-manager",
        },
    }


def _create_wazuh_connector(client, headers, name="Test Wazuh"):
    return client.post(
        "/api/v1/admin/connectors",
        headers=headers,
        json=_wazuh_connector_payload(name),
    )


@pytest.mark.parametrize(
    "endpoint,method",
    [
        ("/api/v1/admin/connectors", "post"),
        ("/api/v1/admin/connectors/nonexistent-id", "patch"),
    ],
)
@pytest.mark.parametrize("role", ["analyst", "read_only"])
def test_connector_admin_routes_reject_non_admin_roles(
    client,
    session_factory,
    endpoint,
    method,
    role,
):
    headers = make_analyst_headers(
        session_factory,
        username=f"connector.{role}",
        role=role,
    )

    if method == "post":
        response = client.post(
            endpoint,
            headers=headers,
            json=_wazuh_connector_payload(),
        )
    else:
        response = client.patch(
            endpoint,
            headers=headers,
            json={"enabled": True},
        )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "endpoint,method",
    [
        ("/api/v1/admin/connectors", "post"),
        ("/api/v1/admin/connectors/nonexistent-id", "patch"),
    ],
)
def test_connector_admin_routes_reject_missing_token(
    client,
    endpoint,
    method,
):
    if method == "post":
        response = client.post(
            endpoint,
            json=_wazuh_connector_payload(),
        )
    else:
        response = client.patch(
            endpoint,
            json={"enabled": True},
        )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_connector_read_routes_require_authentication(client):
    assert client.get("/api/v1/connectors").status_code == 401
    assert (
        client.get("/api/v1/connectors/nonexistent-id").status_code
        == 401
    )


def test_admin_can_create_connector_and_audit_safe_details(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.create.admin",
        role="admin",
    )

    response = _create_wazuh_connector(
        client,
        headers,
        "Production Wazuh",
    )

    assert response.status_code == 201

    result = response.json()
    assert result["name"] == "Production Wazuh"
    assert result["connector_type"] == "wazuh_jsonl"
    assert result["enabled"] is False
    assert result["configuration"] == {
        "jsonl_path": "/var/log/wazuh/alerts.json",
        "manager_name": "test-manager",
    }
    assert "created_by_user_id" not in result

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "connector_created"
    assert events[0].target_user_id is None
    assert events[0].details == {
        "connector_id": result["connector_id"],
        "name": "Production Wazuh",
        "connector_type": "wazuh_jsonl",
    }
    assert "/var/log/wazuh/alerts.json" not in str(events[0].details)


def test_admin_cannot_create_duplicate_connector(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.duplicate.admin",
        role="admin",
    )

    first = _create_wazuh_connector(
        client,
        headers,
        "Duplicate Wazuh",
    )
    second = _create_wazuh_connector(
        client,
        headers,
        "Duplicate Wazuh",
    )

    assert first.status_code == 201
    assert second.status_code == 409

    events = get_security_audit_events(session_factory)
    assert len(events) == 1


def test_authenticated_users_can_list_and_view_connectors(
    client,
    session_factory,
):
    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.read.admin",
        role="admin",
    )

    first = _create_wazuh_connector(
        client,
        admin_headers,
        "First Wazuh",
    )
    second = _create_wazuh_connector(
        client,
        admin_headers,
        "Second Wazuh",
    )

    assert first.status_code == 201
    assert second.status_code == 201

    reader_headers = make_analyst_headers(
        session_factory,
        username="connector.read.reader",
        role="read_only",
    )

    listing = client.get(
        "/api/v1/connectors",
        headers=reader_headers,
    )

    assert listing.status_code == 200
    assert len(listing.json()) == 2

    first_id = first.json()["connector_id"]

    detail = client.get(
        f"/api/v1/connectors/{first_id}",
        headers=reader_headers,
    )

    assert detail.status_code == 200
    assert detail.json()["connector_id"] == first_id
    assert detail.json()["name"] == "First Wazuh"

    missing = client.get(
        "/api/v1/connectors/nonexistent-id",
        headers=reader_headers,
    )

    assert missing.status_code == 404


def test_connector_listing_supports_pagination(
    client,
    session_factory,
):
    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.pagination.admin",
        role="admin",
    )

    for name in ("Pagination One", "Pagination Two", "Pagination Three"):
        response = _create_wazuh_connector(
            client,
            admin_headers,
            name,
        )
        assert response.status_code == 201

    first_page = client.get(
        "/api/v1/connectors?limit=2&offset=0",
        headers=admin_headers,
    )
    second_page = client.get(
        "/api/v1/connectors?limit=2&offset=2",
        headers=admin_headers,
    )

    assert first_page.status_code == 200
    assert second_page.status_code == 200
    assert len(first_page.json()) == 2
    assert len(second_page.json()) == 1

    first_ids = {
        connector["connector_id"]
        for connector in first_page.json()
    }
    second_ids = {
        connector["connector_id"]
        for connector in second_page.json()
    }

    assert first_ids.isdisjoint(second_ids)

    invalid = client.get(
        "/api/v1/connectors?limit=0",
        headers=admin_headers,
    )
    assert invalid.status_code == 422


def test_admin_can_update_connector_and_audit_safe_details(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.update.admin",
        role="admin",
    )

    created = _create_wazuh_connector(
        client,
        headers,
        "Original Wazuh",
    )
    assert created.status_code == 201

    connector_id = created.json()["connector_id"]

    response = client.patch(
        f"/api/v1/admin/connectors/{connector_id}",
        headers=headers,
        json={
            "name": "Updated Wazuh",
            "enabled": True,
            "configuration": {
                "jsonl_path": "/srv/wazuh/alerts.json",
                "manager_name": "production-manager",
            },
        },
    )

    assert response.status_code == 200

    result = response.json()
    assert result["name"] == "Updated Wazuh"
    assert result["enabled"] is True
    assert result["configuration"] == {
        "jsonl_path": "/srv/wazuh/alerts.json",
        "manager_name": "production-manager",
    }

    events = get_security_audit_events(session_factory)
    assert len(events) == 2

    audit = events[1]
    assert audit.action == "connector_updated"
    assert audit.target_user_id is None
    assert audit.details == {
        "connector_id": connector_id,
        "changed_fields": [
            "configuration",
            "enabled",
            "name",
        ],
        "previous_enabled": False,
        "new_enabled": True,
    }

    assert "/srv/wazuh/alerts.json" not in str(audit.details)
    assert "production-manager" not in str(audit.details)


def test_connector_noop_update_does_not_create_audit_event(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.noop.admin",
        role="admin",
    )

    created = _create_wazuh_connector(
        client,
        headers,
        "No-op Wazuh",
    )
    assert created.status_code == 201

    connector_id = created.json()["connector_id"]

    response = client.patch(
        f"/api/v1/admin/connectors/{connector_id}",
        headers=headers,
        json={
            "name": "No-op Wazuh",
            "enabled": False,
            "configuration": {
                "jsonl_path": "/var/log/wazuh/alerts.json",
                "manager_name": "test-manager",
            },
        },
    )

    assert response.status_code == 200

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "connector_created"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"name": "Invalid Type", "connector_type": "unknown"},
        {
            "name": "Unsupported Connector",
            "connector_type": "splunk",
            "configuration": {"jsonl_path": "/tmp/events.jsonl"},
        },
        {
            "name": "Extra Config",
            "connector_type": "wazuh_jsonl",
            "configuration": {
                "jsonl_path": "/tmp/events.jsonl",
                "unexpected": "value",
            },
        },
        {
            "name": "Whitespace Path",
            "connector_type": "wazuh_jsonl",
            "configuration": {"jsonl_path": "   "},
        },
        {
            "name": "Whitespace Manager",
            "connector_type": "wazuh_jsonl",
            "configuration": {
                "jsonl_path": "/tmp/events.jsonl",
                "manager_name": "   ",
            },
        },
        {
            "name": "   ",
            "connector_type": "wazuh_jsonl",
            "configuration": {"jsonl_path": "/tmp/events.jsonl"},
        },
    ],
)
def test_connector_creation_rejects_invalid_payloads(
    client,
    session_factory,
    payload,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.validation.admin",
        role="admin",
    )

    response = client.post(
        "/api/v1/admin/connectors",
        headers=headers,
        json=payload,
    )

    assert response.status_code == 422
    assert get_security_audit_events(session_factory) == []


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"name": None},
        {"enabled": None},
        {"configuration": None},
        {"name": "   "},
        {"unexpected": "value"},
        {"configuration": {"jsonl_path": "/tmp/events.jsonl", "extra": True}},
    ],
)
def test_connector_update_rejects_invalid_payloads(
    client,
    session_factory,
    payload,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.patch.validation.admin",
        role="admin",
    )

    created = _create_wazuh_connector(
        client,
        headers,
        "Patch Validation Wazuh",
    )
    assert created.status_code == 201

    connector_id = created.json()["connector_id"]

    response = client.patch(
        f"/api/v1/admin/connectors/{connector_id}",
        headers=headers,
        json=payload,
    )

    assert response.status_code == 422

    events = get_security_audit_events(session_factory)
    assert len(events) == 1
    assert events[0].action == "connector_created"


def test_connector_update_rejects_unknown_connector(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.missing.admin",
        role="admin",
    )

    response = client.patch(
        "/api/v1/admin/connectors/nonexistent-id",
        headers=headers,
        json={"enabled": True},
    )

    assert response.status_code == 404
    assert get_security_audit_events(session_factory) == []


def test_injected_connector_runtime_starts_and_stops_with_app(session_factory):
    class RecordingRuntime:
        def __init__(self):
            self.started = 0
            self.stopped = 0

        def start(self):
            self.started += 1

        def stop(self):
            self.stopped += 1

        def reconcile(self):
            pass

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    runtime = RecordingRuntime()
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
        connector_runtime_manager=runtime,
    )

    with TestClient(app):
        assert runtime.started == 1
        assert runtime.stopped == 0

    assert runtime.stopped == 1


def test_connector_create_and_update_reconcile_runtime(session_factory):
    class RecordingRuntime:
        def __init__(self):
            self.reconcile_calls = 0

        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            self.reconcile_calls += 1

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    runtime = RecordingRuntime()
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
        connector_runtime_manager=runtime,
    )
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.admin",
        role="admin",
    )

    with TestClient(app) as client:
        created = _create_wazuh_connector(
            client,
            headers,
            "Runtime Integration Connector",
        )
        assert created.status_code == 201
        assert runtime.reconcile_calls == 1

        connector_id = created.json()["connector_id"]
        updated = client.patch(
            f"/api/v1/admin/connectors/{connector_id}",
            headers=headers,
            json={"enabled": True},
        )
        assert updated.status_code == 200
        assert runtime.reconcile_calls == 2


def test_connector_creation_survives_runtime_reconciliation_failure(
    session_factory,
    caplog,
):
    class FailingRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            raise RuntimeError("Simulated runtime failure")

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    app = create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
        connector_runtime_manager=FailingRuntime(),
    )
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.failure.admin",
        role="admin",
    )

    with TestClient(app) as client:
        response = _create_wazuh_connector(
            client,
            headers,
            "Committed Despite Runtime Failure",
        )
        assert response.status_code == 201

        listed = client.get("/api/v1/connectors", headers=headers)
        assert listed.status_code == 200
        assert any(
            item["name"] == "Committed Despite Runtime Failure"
            for item in listed.json()
        )

    assert "RuntimeError" in caplog.text
    assert "Simulated runtime failure" not in caplog.text


def _make_connector_runtime_api_app(session_factory, runtime):
    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[detect_brute_force]),
        session_factory=session_factory,
    )
    return create_app(
        processor=processor,
        session_factory=session_factory,
        initialize_database=None,
        connector_runtime_manager=runtime,
    )


def test_connector_runtime_endpoint_returns_safe_status(session_factory):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    class RecordingRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            pass

        def get_status(self):
            return [
                SimpleNamespace(
                    connector_id=connector_id,
                    name="Runtime Status Connector",
                    source_id="internal-source-id",
                    status="degraded",
                    last_run_at=now,
                    last_success_at=now,
                    consecutive_failures=3,
                    last_error=(
                        "RuntimeError: /private/path/"
                        "contains-sensitive-configuration"
                    ),
                )
            ]

    now = datetime.now(timezone.utc)
    runtime = RecordingRuntime()
    app = _make_connector_runtime_api_app(session_factory, runtime)

    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.status.reader",
        role="read_only",
    )

    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.admin.1",
        role="admin",
    )

    with TestClient(app) as client:
        created = _create_wazuh_connector(
            client,
            admin_headers,
            "Runtime Status Connector",
        )
        assert created.status_code == 201
        connector_id = created.json()["connector_id"]

        response = client.get(
            f"/api/v1/connectors/{connector_id}/runtime",
            headers=headers,
        )

    assert response.status_code == 200
    result = response.json()

    assert result == {
        "connector_id": connector_id,
        "name": "Runtime Status Connector",
        "status": "degraded",
        "last_run_at": result["last_run_at"],
        "last_success_at": result["last_success_at"],
        "consecutive_failures": 3,
    }
    from datetime import datetime as dt

    assert dt.fromisoformat(result["last_run_at"].replace("Z", "+00:00")) == now
    assert dt.fromisoformat(
        result["last_success_at"].replace("Z", "+00:00")
    ) == now
    assert "last_error" not in result
    assert "source_id" not in result
    assert "configuration" not in result
    assert "/private/path/" not in response.text


def test_connector_runtime_endpoint_returns_not_running_without_snapshot(
    session_factory,
):
    class EmptyRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            pass

        def get_status(self):
            return []

    app = _make_connector_runtime_api_app(
        session_factory,
        EmptyRuntime(),
    )
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.empty.reader",
        role="read_only",
    )

    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.admin.2",
        role="admin",
    )

    with TestClient(app) as client:
        created = _create_wazuh_connector(
            client,
            admin_headers,
            "No Runtime Snapshot",
        )
        assert created.status_code == 201

        connector_id = created.json()["connector_id"]
        response = client.get(
            f"/api/v1/connectors/{connector_id}/runtime",
            headers=headers,
        )

    assert response.status_code == 200
    assert response.json() == {
        "connector_id": connector_id,
        "name": "No Runtime Snapshot",
        "status": "not_running",
        "last_run_at": None,
        "last_success_at": None,
        "consecutive_failures": 0,
    }


def test_connector_runtime_endpoint_returns_503_without_runtime_manager(
    client,
    session_factory,
):
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.unavailable.reader",
        role="read_only",
    )

    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.admin.3",
        role="admin",
    )

    created = _create_wazuh_connector(
        client,
        admin_headers,
        "Runtime Unavailable Connector",
    )
    assert created.status_code == 201

    connector_id = created.json()["connector_id"]
    response = client.get(
        f"/api/v1/connectors/{connector_id}/runtime",
        headers=headers,
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Connector runtime monitoring is unavailable."
    )


def test_connector_runtime_endpoint_returns_404_for_unknown_connector(
    session_factory,
):
    class EmptyRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            pass

        def get_status(self):
            return []

    app = _make_connector_runtime_api_app(
        session_factory,
        EmptyRuntime(),
    )
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.missing.reader",
        role="read_only",
    )

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/connectors/nonexistent-id/runtime",
            headers=headers,
        )

    assert response.status_code == 404


def test_connector_runtime_endpoint_requires_authentication(
    session_factory,
):
    class EmptyRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            pass

        def get_status(self):
            return []

    app = _make_connector_runtime_api_app(
        session_factory,
        EmptyRuntime(),
    )

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/connectors/nonexistent-id/runtime",
        )

    assert response.status_code == 401


def test_connector_runtime_endpoint_handles_status_provider_failure(
    session_factory,
    caplog,
):
    class FailingRuntime:
        def start(self):
            pass

        def stop(self):
            pass

        def reconcile(self):
            pass

        def get_status(self):
            raise RuntimeError("Internal runtime failure")

    app = _make_connector_runtime_api_app(
        session_factory,
        FailingRuntime(),
    )
    headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.provider.failure.reader",
        role="read_only",
    )

    admin_headers = make_analyst_headers(
        session_factory,
        username="connector.runtime.admin.4",
        role="admin",
    )

    with TestClient(app) as client:
        created = _create_wazuh_connector(
            client,
            admin_headers,
            "Runtime Provider Failure",
        )
        assert created.status_code == 201

        connector_id = created.json()["connector_id"]
        response = client.get(
            f"/api/v1/connectors/{connector_id}/runtime",
            headers=headers,
        )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Connector runtime status is temporarily unavailable."
    )
    assert "Internal runtime failure" not in response.text


# Ingestion-token API security regression tests


# Ingestion-token API security regression tests

def test_ingestion_and_analyst_credentials_are_not_interchangeable(
    client,
    session_factory,
):
    analyst_headers = make_analyst_headers(
        session_factory,
        username="ingestion.boundary.analyst",
        role="analyst",
    )
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    analyst_ingestion = client.post(
        "/api/v1/events",
        headers=analyst_headers,
        json={"events": events},
    )
    assert analyst_ingestion.status_code == 401

    ingestion_read = client.get(
        "/api/v1/events",
        headers=client.ingestion_headers,
    )
    assert ingestion_read.status_code == 401

    invalid_ingestion = client.post(
        "/api/v1/events",
        headers={"Authorization": "Bearer phyl_ing_invalid"},
        json={"events": events},
    )
    assert invalid_ingestion.status_code == 401


def test_event_ingestion_rejects_missing_credentials(client):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    response = client.post(
        "/api/v1/events",
        json={"events": events},
    )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("role", ["analyst", "read_only"])
def test_ingestion_token_management_requires_admin_role(
    client,
    session_factory,
    role,
):
    headers = make_analyst_headers(
        session_factory,
        username=f"ingestion.nonadmin.{role}",
        role=role,
    )

    create_response = client.post(
        "/api/v1/admin/ingestion-tokens",
        headers=headers,
        json={"label": "Unauthorized token"},
    )
    list_response = client.get(
        "/api/v1/admin/ingestion-tokens",
        headers=headers,
    )

    assert create_response.status_code == 403
    assert list_response.status_code == 403


def test_ingestion_token_management_rejects_missing_authentication(client):
    create_response = client.post(
        "/api/v1/admin/ingestion-tokens",
        json={"label": "Unauthenticated token"},
    )
    list_response = client.get("/api/v1/admin/ingestion-tokens")

    assert create_response.status_code == 401
    assert list_response.status_code == 401


def test_admin_can_create_list_and_revoke_ingestion_token(
    client,
    session_factory,
):
    from engine.auth.ingestion_tokens import hash_ingestion_token
    from engine.database.models import IngestionToken

    admin_headers = make_analyst_headers(
        session_factory,
        username="ingestion.lifecycle.admin",
        role="admin",
    )

    created = client.post(
        "/api/v1/admin/ingestion-tokens",
        headers=admin_headers,
        json={
            "label": "Production event forwarder",
            "expires_in_days": 30,
        },
    )

    assert created.status_code == 201
    created_data = created.json()
    raw_token = created_data["token"]
    token_id = created_data["token_id"]

    assert raw_token.startswith("phyl_ing_")
    assert created_data["label"] == "Production event forwarder"
    assert created_data["expires_at"] > created_data["created_at"]

    with session_factory() as session:
        stored = session.get(IngestionToken, token_id)
        assert stored is not None
        assert stored.token_hash == hash_ingestion_token(raw_token)
        assert raw_token not in stored.token_hash

    listed = client.get(
        "/api/v1/admin/ingestion-tokens",
        headers=admin_headers,
    )

    assert listed.status_code == 200
    listed_data = listed.json()
    listed_token = next(
        item for item in listed_data
        if item["token_id"] == token_id
    )
    assert listed_token["label"] == "Production event forwarder"
    assert "token" not in listed_token
    assert "token_hash" not in listed_token

    audits = get_security_audit_events(session_factory)
    created_audit = next(
        audit for audit in audits
        if audit.action == "ingestion_token_created"
    )
    from datetime import datetime

    assert created_audit.details["token_id"] == token_id
    assert created_audit.details["label"] == "Production event forwarder"
    assert (
        datetime.fromisoformat(created_audit.details["expires_at"])
        == datetime.fromisoformat(created_data["expires_at"].replace("Z", "+00:00"))
    )
    assert raw_token not in str(created_audit.details)

    revoked = client.delete(
        f"/api/v1/admin/ingestion-tokens/{token_id}",
        headers=admin_headers,
    )

    assert revoked.status_code == 200
    assert revoked.json() == {
        "token_id": token_id,
        "revoked": True,
    }

    repeated_revoke = client.delete(
        f"/api/v1/admin/ingestion-tokens/{token_id}",
        headers=admin_headers,
    )
    assert repeated_revoke.status_code == 409

    with session_factory() as session:
        stored = session.get(IngestionToken, token_id)
        assert stored.revoked_at is not None

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]
    ingestion_after_revoke = client.post(
        "/api/v1/events",
        headers={"Authorization": f"Bearer {raw_token}"},
        json={"events": events},
    )
    assert ingestion_after_revoke.status_code == 401

    audits = get_security_audit_events(session_factory)
    revoked_audits = [
        audit for audit in audits
        if audit.action == "ingestion_token_revoked"
    ]
    assert len(revoked_audits) == 1
    assert revoked_audits[0].details == {
        "token_id": token_id,
        "label": "Production event forwarder",
    }
    assert raw_token not in str(audits)


def test_ingestion_endpoint_enforces_rate_limit(client):
    from api.security.ingestion_rate_limiter import IngestionRateLimiter

    client.app.state.ingestion_rate_limiter = IngestionRateLimiter(
        token_request_limit=1,
        token_event_limit=500,
        ip_request_limit=10,
        ip_event_limit=500,
    )

    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]
    payload = {"events": events}

    first = client.post(
        "/api/v1/events",
        headers=client.ingestion_headers,
        json=payload,
    )
    assert first.status_code == 200

    second = client.post(
        "/api/v1/events",
        headers=client.ingestion_headers,
        json=payload,
    )
    assert second.status_code == 429
    assert int(second.headers["retry-after"]) >= 1
    assert second.json()["detail"] == (
        "Ingestion rate limit exceeded. Try again later."
    )
