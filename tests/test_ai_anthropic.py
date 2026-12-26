import asyncio
import json

import pytest

from tests.test_ai_evidence import incident_detail

from api.services.ai_evidence import build_incident_evidence_snapshot
from engine.ai.providers.anthropic import (
    ANTHROPIC_API_VERSION,
    ANTHROPIC_ENDPOINT,
    ANTHROPIC_HOST,
    AnthropicProvider,
    _build_anthropic_output_schema,
)
from engine.ai.schemas import AIAnalysisResult


class FakeHTTPTransport:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def post_json(self, endpoint, *, headers, payload):
        self.calls.append({
            "endpoint": endpoint,
            "headers": headers,
            "payload": payload,
        })
        return self.response


def valid_analysis(incident_detail):
    return {
        "summary": "Suspicious authentication activity detected.",
        "findings": [{
            "title": "Repeated failed authentication",
            "description": "Multiple failed attempts were observed.",
            "severity": "high",
            "confidence": "high",
            "evidence_references": [{
                "evidence_type": "detection",
                "evidence_id": incident_detail.detections[0].detection_id,
            }],
        }],
        "uncertainties": ["The actor's identity is not established."],
        "recommended_steps": ["Review the affected account."],
    }


def make_provider(response):
    return AnthropicProvider(
        model_name="test-model",
        api_key="test-secret",
        http_transport=FakeHTTPTransport(json.dumps(response).encode()),
    )


def test_anthropic_provider_sends_bounded_read_only_request(incident_detail):
    expected = valid_analysis(incident_detail)

    fake_http = FakeHTTPTransport(json.dumps({
        "stop_reason": "end_turn",
        "content": [{
            "type": "text",
            "text": json.dumps(expected),
        }],
    }).encode())

    provider = AnthropicProvider(
        model_name="test-model",
        api_key="test-secret",
        http_transport=fake_http,
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)
    result = asyncio.run(provider.analyze(snapshot))

    call = fake_http.calls[0]
    assert call["endpoint"] == ANTHROPIC_ENDPOINT
    assert call["headers"]["x-api-key"] == "test-secret"
    assert call["headers"]["anthropic-version"] == ANTHROPIC_API_VERSION
    assert call["payload"]["model"] == "test-model"
    assert call["payload"]["max_tokens"] == 8192
    assert "tools" not in call["payload"]
    assert call["payload"]["messages"][0]["role"] == "user"
    assert "system" in call["payload"]
    assert call["payload"]["output_config"]["format"]["type"] == "json_schema"
    assert result.provider == "anthropic"
    assert result.model == "test-model"
    assert json.loads(result.content) == expected
    assert ANTHROPIC_HOST == "api.anthropic.com"


def test_anthropic_schema_removes_unsupported_max_items():
    schema = _build_anthropic_output_schema()

    def inspect(value):
        if isinstance(value, dict):
            assert "maxItems" not in value
            for child in value.values():
                inspect(child)
        elif isinstance(value, list):
            for child in value:
                inspect(child)

    inspect(schema)

    assert schema["required"] == sorted(schema["properties"])
    assert schema["$defs"]["AIFinding"]["required"] == sorted(
        schema["$defs"]["AIFinding"]["properties"]
    )


def test_anthropic_schema_does_not_mutate_phylon_schema():
    original = AIAnalysisResult.model_json_schema()
    _build_anthropic_output_schema()
    unchanged = AIAnalysisResult.model_json_schema()

    assert original == unchanged
    assert "maxItems" in original["properties"]["findings"]


@pytest.mark.parametrize(
    "response",
    [
        {"stop_reason": "max_tokens", "content": []},
        {"stop_reason": "refusal", "content": []},
        {"stop_reason": "end_turn", "content": None},
        {"stop_reason": "end_turn", "content": ["invalid"]},
        {
            "stop_reason": "end_turn",
            "content": [{"type": "image", "source": {}}],
        },
        {
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": ""}],
        },
        {
            "stop_reason": "end_turn",
            "content": [
                {"type": "text", "text": '{"summary":"first"}'},
                {"type": "text", "text": '{"summary":"second"}'},
            ],
        },
        {
            "stop_reason": "end_turn",
            "content": [{"type": "refusal", "text": "Request refused."}],
        },
    ],
)
def test_anthropic_provider_rejects_invalid_responses(
    response, incident_detail
):
    provider = make_provider(response)
    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError):
        asyncio.run(provider.analyze(snapshot))


def test_anthropic_provider_rejects_invalid_json(incident_detail):
    provider = AnthropicProvider(
        model_name="test-model",
        api_key="test-secret",
        http_transport=FakeHTTPTransport(
            b'{"stop_reason":"end_turn","content":[{"type":"text","text":"not-json"}]}'
        ),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="PHYLON contract"):
        asyncio.run(provider.analyze(snapshot))


def test_anthropic_provider_rejects_contract_violations(incident_detail):
    invalid = valid_analysis(incident_detail)
    invalid["findings"][0]["evidence_references"] = []

    provider = make_provider({
        "stop_reason": "end_turn",
        "content": [{
            "type": "text",
            "text": json.dumps(invalid),
        }],
    })

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="PHYLON contract"):
        asyncio.run(provider.analyze(snapshot))


def test_anthropic_provider_rejects_missing_api_key(monkeypatch):
    monkeypatch.delenv("PHYLON_ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("PHYLON_ANTHROPIC_MODEL", "test-model")

    with pytest.raises(ValueError, match="API key"):
        AnthropicProvider()


def test_anthropic_provider_rejects_missing_model(monkeypatch):
    monkeypatch.setenv("PHYLON_ANTHROPIC_API_KEY", "test-secret")
    monkeypatch.delenv("PHYLON_ANTHROPIC_MODEL", raising=False)

    with pytest.raises(ValueError, match="model name"):
        AnthropicProvider()
