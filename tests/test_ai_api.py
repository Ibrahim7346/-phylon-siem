import json

import pytest
from fastapi.testclient import TestClient

from api.main import create_app
from engine.ai.providers.base import AIProviderResponse
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.pipeline.processor import EventProcessor
from tests.test_api import (
    make_analyst_headers,
    make_failed_attempts,
    make_ingestion_headers,
    make_secondary_detection,
)


class FakeAIProvider:
    provider_name = "test-provider"
    model_name = "test-model"

    def __init__(self, error=None):
        self.error = error

    async def analyze(self, snapshot):
        if self.error:
            raise self.error

        content = json.dumps({
            "summary": "Suspicious authentication activity was detected.",
            "findings": [{
                "title": "Repeated authentication failures",
                "description": "Multiple failed authentication attempts are present.",
                "severity": "high",
                "confidence": "high",
                "evidence_references": [
                    {
                        "evidence_type": "event",
                        "evidence_id": snapshot.events[0].event_id,
                    },
                    {
                        "evidence_type": "detection",
                        "evidence_id": snapshot.detections[0].detection_id,
                    },
                ],
            }],
            "uncertainties": ["The actor's identity is not established."],
            "recommended_steps": ["Review the affected account."],
        })

        return AIProviderResponse(
            provider=self.provider_name,
            model=self.model_name,
            content=content,
        )


@pytest.fixture
def ai_api(session_factory):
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
        ai_provider=FakeAIProvider(),
    )

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/events",
            json={
                "events": [
                    event.model_dump(mode="json")
                    for event in make_failed_attempts()
                ]
            },
            headers=make_ingestion_headers(session_factory),
        )
        assert response.status_code == 200
        incident_id = response.json()["incidents"][0]["incident_id"]
        yield client, incident_id, session_factory


def test_analyst_can_request_incident_ai_analysis(ai_api):
    client, incident_id, session_factory = ai_api
    headers = make_analyst_headers(
        session_factory,
        username="ai.analyst",
        role="analyst",
    )

    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "succeeded"
    assert body["provider"] == "test-provider"
    assert body["model"] == "test-model"
    assert body["result"]["findings"]
    assert "evidence_snapshot" not in body
    assert "requested_by_user_id" not in body


def test_read_only_can_view_but_not_request_ai_analysis(ai_api):
    client, incident_id, session_factory = ai_api

    analyst_headers = make_analyst_headers(
        session_factory,
        username="ai.writer",
        role="analyst",
    )
    read_only_headers = make_analyst_headers(
        session_factory,
        username="ai.viewer",
        role="read_only",
    )

    created = client.post(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=analyst_headers,
    )
    assert created.status_code == 200

    viewed = client.get(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=read_only_headers,
    )
    assert viewed.status_code == 200
    assert len(viewed.json()) == 1

    rejected = client.post(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=read_only_headers,
    )
    assert rejected.status_code == 403


def test_provider_failure_is_persisted_safely(ai_api):
    client, incident_id, session_factory = ai_api
    client.app.state.ai_provider.error = RuntimeError(
        "Sensitive provider error detail"
    )
    headers = make_analyst_headers(
        session_factory,
        username="ai.failure",
        role="analyst",
    )

    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "failed"
    assert body["failure_code"] == "provider_unavailable"
    assert body["result"] is None
    assert "Sensitive provider error detail" not in response.text

    history = client.get(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=headers,
    )
    assert history.status_code == 200
    assert history.json()[0]["analysis_id"] == body["analysis_id"]


def test_unconfigured_provider_returns_service_unavailable(ai_api):
    client, incident_id, session_factory = ai_api
    client.app.state.ai_provider = None
    headers = make_analyst_headers(
        session_factory,
        username="ai.unconfigured",
        role="analyst",
    )

    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=headers,
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "AI analysis provider is not configured."

    history = client.get(
        f"/api/v1/incidents/{incident_id}/ai-analysis",
        headers=headers,
    )
    assert history.status_code == 200
    assert history.json() == []


def test_ai_analysis_endpoints_return_404_for_unknown_incident(ai_api):
    client, _, session_factory = ai_api
    headers = make_analyst_headers(
        session_factory,
        username="ai.missing",
        role="analyst",
    )
    unknown_id = "incident-does-not-exist"

    created = client.post(
        f"/api/v1/incidents/{unknown_id}/ai-analysis",
        headers=headers,
    )
    assert created.status_code == 404

    viewed = client.get(
        f"/api/v1/incidents/{unknown_id}/ai-analysis",
        headers=headers,
    )
    assert viewed.status_code == 404
