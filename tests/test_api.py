import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.database.base import Base
from engine.database.models import EventRecord, SecurityAuditEvent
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
        yield test_client


def test_health_check(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_api_ingestion_persists_event_evidence(client, session_factory):
    events = make_failed_attempts()

    response = client.post(
        "/api/v1/events",
        json={"events": [
            event.model_dump(mode="json")
            for event in events
        ]},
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
    )

    second = client.post(
        "/api/v1/events",
        json={"events": events},
    )

    assert first.status_code == 200
    assert first.json()["detection_count"] == 1

    assert second.status_code == 200
    assert second.json()["detection_count"] == 0


def test_list_events_requires_authentication(client):
    response = client.get("/api/v1/events")

    assert response.status_code == 401


def test_list_events_returns_persisted_records(client, analyst_headers):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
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

    no_match = client.get(
        "/api/v1/events",
        params={"search": "definitely-not-a-real-event"},
        headers=analyst_headers,
    )

    assert no_match.status_code == 200
    assert no_match.json() == []


def test_get_event_detail_returns_raw_evidence(client, analyst_headers):
    events = make_failed_attempts()
    payload = [
        event.model_dump(mode="json")
        for event in events
    ]

    ingestion = client.post(
        "/api/v1/events",
        json={"events": payload},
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

    ingestion = client.post("/api/v1/events", json={"events": payload})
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

    client.post("/api/v1/events", json={"events": events})

    response = client.get("/api/v1/detections", headers=analyst_headers)

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["rule_id"] == "PHY-AUTH-001"


def test_list_detections_with_severity_filter(client, analyst_headers):
    events = [
        event.model_dump(mode="json")
        for event in make_failed_attempts()
    ]

    client.post("/api/v1/events", json={"events": events})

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

    client.post("/api/v1/events", json={"events": events})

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
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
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
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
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
        ingestion = test_client.post(
            "/api/v1/events",
            json={"events": events},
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



@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/v1/detections",
        "/api/v1/incidents",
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
