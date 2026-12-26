import asyncio
import json

import pytest

from api.main import _configured_ai_provider
from api.services.ai_evidence import build_incident_evidence_snapshot
from tests.test_ai_evidence import incident_detail
from engine.ai.providers.openai import (
    OPENAI_ENDPOINT,
    OPENAI_HOST,
    OpenAIProvider,
)
from engine.ai.providers.anthropic import AnthropicProvider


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


def test_openai_provider_sends_bounded_read_only_request(incident_detail):
    expected = {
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

    fake_http = FakeHTTPTransport(json.dumps({
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "output_text",
                "text": json.dumps(expected),
            }],
        }],
    }).encode())

    provider = OpenAIProvider(
        model_name="test-model",
        api_key="test-secret",
        http_transport=fake_http,
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)
    result = asyncio.run(provider.analyze(snapshot))

    call = fake_http.calls[0]
    assert call["endpoint"] == OPENAI_ENDPOINT
    assert call["headers"]["Authorization"] == "Bearer test-secret"
    assert call["payload"]["store"] is False
    assert call["payload"]["tools"] == []
    assert call["payload"]["model"] == "test-model"
    assert result.provider == "openai"
    assert result.model == "test-model"
    assert json.loads(result.content) == expected
    assert OPENAI_HOST == "api.openai.com"


def test_openai_provider_rejects_explicit_empty_api_key(monkeypatch):
    monkeypatch.setenv("PHYLON_OPENAI_API_KEY", "environment-secret")
    monkeypatch.setenv("PHYLON_OPENAI_MODEL", "test-model")

    with pytest.raises(ValueError, match="API key"):
        OpenAIProvider(api_key="")


def test_openai_provider_rejects_explicit_empty_model(monkeypatch):
    monkeypatch.setenv("PHYLON_OPENAI_API_KEY", "environment-secret")
    monkeypatch.setenv("PHYLON_OPENAI_MODEL", "environment-model")

    with pytest.raises(ValueError, match="model name"):
        OpenAIProvider(model_name="")


def make_provider_response(response):
    return OpenAIProvider(
        model_name="test-model",
        api_key="test-secret",
        http_transport=FakeHTTPTransport(
            json.dumps(response).encode()
        ),
    )


@pytest.mark.parametrize(
    "response",
    [
        {"status": "completed", "output": None},
        {"status": "completed", "output": {}},
        {"status": "completed", "output": ["invalid-item"]},
        {
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": None,
            }],
        },
        {
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": ["invalid-content"],
            }],
        },
    ],
)
def test_openai_provider_rejects_malformed_response(response, incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = make_provider_response(response)

    with pytest.raises(ValueError):
        asyncio.run(provider.analyze(snapshot))


def test_openai_provider_rejects_refusal_response(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = make_provider_response({
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{
                "type": "refusal",
                "refusal": "Request refused.",
            }],
        }],
    })

    with pytest.raises(ValueError, match="refused"):
        asyncio.run(provider.analyze(snapshot))


def test_openai_provider_rejects_multiple_output_texts(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = make_provider_response({
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [
                {"type": "output_text", "text": '{"summary":"first"}'},
                {"type": "output_text", "text": '{"summary":"second"}'},
            ],
        }],
    })

    with pytest.raises(ValueError, match="unambiguous"):
        asyncio.run(provider.analyze(snapshot))


def test_ai_provider_factory_defaults_to_disabled(monkeypatch):
    monkeypatch.delenv("PHYLON_AI_PROVIDER", raising=False)
    monkeypatch.setenv("PHYLON_OPENAI_API_KEY", "test-secret")
    monkeypatch.setenv("PHYLON_OPENAI_MODEL", "test-model")

    assert _configured_ai_provider() is None


def test_ai_provider_factory_uses_openai_when_explicitly_selected(monkeypatch):
    monkeypatch.setenv("PHYLON_AI_PROVIDER", "openai")
    monkeypatch.setenv("PHYLON_OPENAI_API_KEY", "test-secret")
    monkeypatch.setenv("PHYLON_OPENAI_MODEL", "test-model")

    provider = _configured_ai_provider()

    assert isinstance(provider, OpenAIProvider)
    assert provider.provider_name == "openai"
    assert provider.model_name == "test-model"


def test_ai_provider_factory_uses_anthropic_when_explicitly_selected(monkeypatch):
    monkeypatch.setenv("PHYLON_AI_PROVIDER", "anthropic")
    monkeypatch.setenv("PHYLON_ANTHROPIC_API_KEY", "test-secret")
    monkeypatch.setenv("PHYLON_ANTHROPIC_MODEL", "test-model")

    provider = _configured_ai_provider()

    assert isinstance(provider, AnthropicProvider)
    assert provider.provider_name == "anthropic"
    assert provider.model_name == "test-model"


def test_ai_provider_factory_rejects_missing_openai_model(monkeypatch):
    monkeypatch.setenv("PHYLON_AI_PROVIDER", "openai")
    monkeypatch.setenv("PHYLON_OPENAI_API_KEY", "test-secret")
    monkeypatch.delenv("PHYLON_OPENAI_MODEL", raising=False)

    with pytest.raises(ValueError, match="model name"):
        _configured_ai_provider()


def test_ai_provider_factory_rejects_missing_anthropic_model(monkeypatch):
    monkeypatch.setenv("PHYLON_AI_PROVIDER", "anthropic")
    monkeypatch.setenv("PHYLON_ANTHROPIC_API_KEY", "test-secret")
    monkeypatch.delenv("PHYLON_ANTHROPIC_MODEL", raising=False)

    with pytest.raises(ValueError, match="model name"):
        _configured_ai_provider()


def test_ai_provider_factory_rejects_unknown_provider(monkeypatch):
    monkeypatch.setenv("PHYLON_AI_PROVIDER", "unknown")

    with pytest.raises(ValueError, match="PHYLON_AI_PROVIDER"):
        _configured_ai_provider()
