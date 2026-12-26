import asyncio
import json

import httpx
import pytest

from api.services.ai_evidence import build_incident_evidence_snapshot
from engine.ai.providers.ollama import (
    OLLAMA_ENDPOINT,
    OLLAMA_MAX_RESPONSE_BYTES,
    OllamaProvider,
)
from tests.test_ai_evidence import incident_detail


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


def make_response(model, content):
    return {
        "model": model,
        "message": {
            "role": "assistant",
            "content": content,
        },
        "done": True,
    }


def make_provider(response, *, status_code=200):
    def handler(request):
        return httpx.Response(
            status_code,
            json=response,
        )

    transport = httpx.MockTransport(handler)

    return OllamaProvider(
        model_name="test-model",
        http_transport=transport,
    )


def test_ollama_provider_sends_local_bounded_json_request(incident_detail):
    expected = valid_analysis(incident_detail)
    calls = []

    def handler(request):
        calls.append(request)

        return httpx.Response(
            200,
            json=make_response(
                "test-model",
                json.dumps(expected),
            ),
        )

    provider = OllamaProvider(
        model_name="test-model",
        http_transport=httpx.MockTransport(handler),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)
    result = asyncio.run(provider.analyze(snapshot))

    request = calls[0]
    payload = json.loads(request.content)

    assert str(request.url) == OLLAMA_ENDPOINT
    assert request.method == "POST"
    assert request.headers["content-type"] == "application/json"
    assert payload["model"] == "test-model"
    assert payload["stream"] is False
    assert payload["format"] == "json"
    assert payload["options"]["temperature"] == 0
    assert payload["options"]["num_ctx"] == 4096
    assert payload["options"]["num_predict"] == 2048
    assert payload["messages"][0]["role"] == "system"
    assert payload["messages"][1]["role"] == "user"
    assert result.provider == "ollama"
    assert result.model == "test-model"
    assert json.loads(result.content) == expected


def test_ollama_provider_uses_default_model(monkeypatch):
    monkeypatch.delenv("PHYLON_OLLAMA_MODEL", raising=False)

    provider = OllamaProvider()

    assert provider.provider_name == "ollama"
    assert provider.model_name == "llama3.2:1b-instruct-q4_1"


def test_ollama_provider_reads_model_from_environment(monkeypatch):
    monkeypatch.setenv("PHYLON_OLLAMA_MODEL", "custom-model")

    provider = OllamaProvider()

    assert provider.model_name == "custom-model"


@pytest.mark.parametrize("model_name", ["", " "])
def test_ollama_provider_rejects_invalid_model(model_name):
    with pytest.raises(ValueError, match="model name"):
        OllamaProvider(model_name=model_name)


@pytest.mark.parametrize(
    "response",
    [
        [],
        None,
        {"model": "test-model", "message": {}, "done": True},
        {
            "model": "test-model",
            "message": {"role": "user", "content": "{}"},
            "done": True,
        },
        {
            "model": "test-model",
            "message": {"role": "assistant", "content": ""},
            "done": True,
        },
        {
            "model": "test-model",
            "message": {"role": "assistant", "content": "{}"},
            "done": False,
        },
        {
            "model": "unexpected-model",
            "message": {"role": "assistant", "content": "{}"},
            "done": True,
        },
    ],
)
def test_ollama_provider_rejects_malformed_responses(
    response,
    incident_detail,
):
    provider = make_provider(response)
    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError):
        asyncio.run(provider.analyze(snapshot))


def test_ollama_provider_rejects_invalid_response_json(incident_detail):
    provider = OllamaProvider(
        model_name="test-model",
        http_transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                content=b"not-json",
            )
        ),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="invalid JSON"):
        asyncio.run(provider.analyze(snapshot))


def test_ollama_provider_rejects_unexpected_http_status(incident_detail):
    provider = make_provider(
        make_response("test-model", "{}"),
        status_code=503,
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="unsuccessful"):
        asyncio.run(provider.analyze(snapshot))


@pytest.mark.parametrize(
    ("error_text", "expected_reason"),
    [
        ("model 'missing-model' not found", "http_model_unavailable"),
        ("maximum context length exceeded", "http_context_limit"),
        ("unsupported format: json", "http_format_rejected"),
        ("invalid request payload", "http_request_rejected"),
        ("unexpected internal failure", "http_unclassified"),
    ],
)
def test_ollama_provider_classifies_http_errors_safely(
    incident_detail,
    error_text,
    expected_reason,
):
    provider = OllamaProvider(
        model_name="test-model",
        http_transport=httpx.MockTransport(
            lambda request: httpx.Response(
                400,
                json={"error": error_text},
            )
        ),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="unsuccessful") as exc_info:
        asyncio.run(provider.analyze(snapshot))

    assert exc_info.value.reason_code == expected_reason
    assert exc_info.value.http_status == 400
    assert error_text not in str(exc_info.value)


def test_ollama_provider_rejects_redirects(incident_detail):
    provider = OllamaProvider(
        model_name="test-model",
        http_transport=httpx.MockTransport(
            lambda request: httpx.Response(
                302,
                headers={"Location": "http://example.com"},
            )
        ),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="unsuccessful"):
        asyncio.run(provider.analyze(snapshot))


def test_ollama_provider_rejects_oversized_response(incident_detail):
    oversized = b"x" * (OLLAMA_MAX_RESPONSE_BYTES + 1)

    provider = OllamaProvider(
        model_name="test-model",
        http_transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                content=oversized,
            )
        ),
    )

    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(ValueError, match="size limit"):
        asyncio.run(provider.analyze(snapshot))


def test_ai_provider_factory_uses_ollama_when_explicitly_selected(monkeypatch):
    from api.main import _configured_ai_provider

    monkeypatch.setenv("PHYLON_AI_PROVIDER", "ollama")
    monkeypatch.setenv("PHYLON_OLLAMA_MODEL", "test-model")

    provider = _configured_ai_provider()

    assert isinstance(provider, OllamaProvider)
    assert provider.provider_name == "ollama"
    assert provider.model_name == "test-model"


def test_ai_provider_factory_uses_default_ollama_model(monkeypatch):
    from api.main import _configured_ai_provider

    monkeypatch.setenv("PHYLON_AI_PROVIDER", "ollama")
    monkeypatch.delenv("PHYLON_OLLAMA_MODEL", raising=False)

    provider = _configured_ai_provider()

    assert isinstance(provider, OllamaProvider)
    assert provider.model_name == "llama3.2:1b-instruct-q4_1"
