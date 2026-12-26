"""Local Ollama adapter for PHYLON incident analysis."""

import json
import os
from typing import Any

import httpx

from engine.ai.prompts.incident_analysis import (
    build_incident_analysis_messages,
)
from engine.ai.providers.base import AIProviderResponse
from engine.ai.schemas import IncidentEvidenceSnapshot


OLLAMA_ENDPOINT = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL_ENV = "PHYLON_OLLAMA_MODEL"
OLLAMA_DEFAULT_MODEL = "llama3.2:1b-instruct-q4_1"

OLLAMA_TIMEOUT_SECONDS = 300.0
OLLAMA_MAX_REQUEST_BYTES = 512 * 1024
OLLAMA_MAX_RESPONSE_BYTES = 256 * 1024


class OllamaProviderError(ValueError):
    """Sanitized, machine-readable Ollama adapter failure."""

    def __init__(
        self,
        reason_code: str,
        message: str,
        *,
        http_status: int | None = None,
    ):
        super().__init__(message)
        self.reason_code = reason_code
        self.http_status = http_status


class OllamaProvider:
    """Read-only incident analysis using a local Ollama instance."""

    provider_name = "ollama"

    def __init__(
        self,
        *,
        model_name: str | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ):
        resolved_model = (
            model_name
            if model_name is not None
            else os.environ.get(OLLAMA_MODEL_ENV, OLLAMA_DEFAULT_MODEL)
        )

        if (
            not isinstance(resolved_model, str)
            or not resolved_model.strip()
            or len(resolved_model.strip()) > 128
        ):
            raise OllamaProviderError("invalid_model", "A valid Ollama model name is required.")

        self.model_name = resolved_model.strip()
        self._http_transport = http_transport

    async def analyze(
        self,
        snapshot: IncidentEvidenceSnapshot,
    ) -> AIProviderResponse:
        messages = build_incident_analysis_messages(snapshot)

        payload = {
            "model": self.model_name,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0,
                "num_ctx": 4096,
                "num_predict": 2048,
            },
        }

        request_body = json.dumps(
            payload,
            separators=(",", ":"),
        ).encode("utf-8")

        if len(request_body) > OLLAMA_MAX_REQUEST_BYTES:
            raise OllamaProviderError("request_too_large", "Ollama request exceeds size limit.")

        async with httpx.AsyncClient(
            transport=self._http_transport,
            timeout=httpx.Timeout(OLLAMA_TIMEOUT_SECONDS),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            async with client.stream(
                "POST",
                OLLAMA_ENDPOINT,
                headers={"Content-Type": "application/json"},
                content=request_body,
            ) as response:
                if response.status_code != 200:
                    error_body = bytearray()

                    async for chunk in response.aiter_bytes(chunk_size=4096):
                        remaining = 8192 - len(error_body)
                        error_body.extend(chunk[:remaining])

                        if len(chunk) > remaining:
                            break

                    error_category = "unclassified"
                    try:
                        error_data = json.loads(error_body)
                        if isinstance(error_data, dict):
                            error_text = error_data.get("error")
                            if isinstance(error_text, str):
                                normalized = error_text.casefold()
                                if "model" in normalized and (
                                    "not found" in normalized
                                    or "does not exist" in normalized
                                ):
                                    error_category = "model_unavailable"
                                elif "context" in normalized:
                                    error_category = "context_limit"
                                elif "format" in normalized or "json" in normalized:
                                    error_category = "format_rejected"
                                elif "request" in normalized or "invalid" in normalized:
                                    error_category = "request_rejected"
                    except (ValueError, TypeError):
                        pass

                    raise OllamaProviderError(
                        f"http_{error_category}",
                        "Ollama returned an unsuccessful response.",
                        http_status=response.status_code,
                    )

                content = bytearray()

                async for chunk in response.aiter_bytes():
                    content.extend(chunk)

                    if len(content) > OLLAMA_MAX_RESPONSE_BYTES:
                        raise OllamaProviderError("response_too_large", "Ollama response exceeds size limit.")

        try:
            data: Any = json.loads(content)
        except (ValueError, TypeError):
            raise OllamaProviderError("invalid_json", "Ollama returned invalid JSON.") from None

        if not isinstance(data, dict):
            raise OllamaProviderError("invalid_response_shape", "Ollama response must be an object.")

        returned_model = data.get("model")
        message = data.get("message")

        if returned_model != self.model_name:
            raise OllamaProviderError("unexpected_model", "Ollama returned an unexpected model identity.")

        if data.get("done") is not True:
            raise OllamaProviderError("incomplete_response", "Ollama response did not complete.")

        if not isinstance(message, dict):
            raise OllamaProviderError("missing_message", "Ollama response is missing its message.")

        if message.get("role") != "assistant":
            raise OllamaProviderError("invalid_role", "Ollama response has an invalid message role.")

        response_content = message.get("content")

        if (
            not isinstance(response_content, str)
            or not response_content.strip()
            or len(response_content.encode("utf-8")) > 65536
        ):
            raise OllamaProviderError("invalid_content", "Ollama returned invalid analysis content.")

        return AIProviderResponse(
            provider=self.provider_name,
            model=self.model_name,
            content=response_content,
        )
