"""Anthropic Messages API adapter for PHYLON incident analysis."""

import json
import os
from typing import Any

from pydantic import ValidationError

from engine.ai.prompts.incident_analysis import (
    build_incident_analysis_messages,
)
from engine.ai.providers.base import AIProviderResponse
from engine.ai.providers.http import AIHTTPTransport
from engine.ai.schemas import AIAnalysisResult, IncidentEvidenceSnapshot


ANTHROPIC_ENDPOINT = "https://api.anthropic.com/v1/messages"
ANTHROPIC_HOST = "api.anthropic.com"
ANTHROPIC_API_VERSION = "2023-06-01"
ANTHROPIC_API_KEY_ENV = "PHYLON_ANTHROPIC_API_KEY"
ANTHROPIC_MODEL_ENV = "PHYLON_ANTHROPIC_MODEL"
ANTHROPIC_MAX_TOKENS = 8192


def _build_anthropic_output_schema() -> dict[str, Any]:
    """Build a provider-compatible schema; PHYLON validates the full contract."""
    schema = AIAnalysisResult.model_json_schema()

    def normalize(value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                normalize(item)
            return

        if not isinstance(value, dict):
            return

        # Anthropic does not reliably enforce maxItems. PHYLON enforces it
        # locally after receiving the response.
        value.pop("maxItems", None)

        properties = value.get("properties")
        if value.get("type") == "object" and isinstance(properties, dict):
            # Require every declared property. Optional PHYLON lists can be [].
            value["required"] = sorted(properties)

        for item in value.values():
            normalize(item)

    normalize(schema)
    return schema


class AnthropicProvider:
    """Read-only incident analysis using Anthropic's Messages API."""

    provider_name = "anthropic"

    def __init__(
        self,
        *,
        model_name: str | None = None,
        api_key: str | None = None,
        http_transport: AIHTTPTransport | None = None,
    ):
        resolved_key = (
            api_key
            if api_key is not None
            else os.environ.get(ANTHROPIC_API_KEY_ENV)
        )
        resolved_model = (
            model_name
            if model_name is not None
            else os.environ.get(ANTHROPIC_MODEL_ENV)
        )

        if not isinstance(resolved_key, str) or not resolved_key.strip():
            raise ValueError("Anthropic API key is not configured.")

        if (
            not isinstance(resolved_model, str)
            or not resolved_model.strip()
            or len(resolved_model.strip()) > 128
        ):
            raise ValueError("A valid Anthropic model name is required.")

        self._api_key = resolved_key.strip()
        self.model_name = resolved_model.strip()
        self.http_transport = http_transport or AIHTTPTransport(
            allowed_hosts={ANTHROPIC_HOST}
        )

    async def analyze(
        self,
        snapshot: IncidentEvidenceSnapshot,
    ) -> AIProviderResponse:
        messages = build_incident_analysis_messages(snapshot)

        payload: dict[str, Any] = {
            "model": self.model_name,
            "max_tokens": ANTHROPIC_MAX_TOKENS,
            "system": messages[0]["content"],
            "messages": [
                {
                    "role": "user",
                    "content": messages[1]["content"],
                }
            ],
            "output_config": {
                "format": {
                    "type": "json_schema",
                    "schema": _build_anthropic_output_schema(),
                }
            },
        }

        response_bytes = await self.http_transport.post_json(
            ANTHROPIC_ENDPOINT,
            headers={
                "x-api-key": self._api_key,
                "anthropic-version": ANTHROPIC_API_VERSION,
                "content-type": "application/json",
            },
            payload=payload,
        )

        try:
            response = json.loads(response_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Anthropic returned an invalid response.") from None

        if not isinstance(response, dict):
            raise ValueError("Anthropic returned an invalid response structure.")

        if response.get("stop_reason") != "end_turn":
            raise ValueError("Anthropic did not complete the analysis response.")

        content = response.get("content")
        if not isinstance(content, list):
            raise ValueError("Anthropic returned invalid message content.")

        output_text = []

        for block in content:
            if not isinstance(block, dict):
                raise ValueError("Anthropic returned an invalid content block.")

            if block.get("type") == "refusal":
                raise ValueError("Anthropic refused the analysis request.")

            if block.get("type") != "text":
                raise ValueError("Anthropic returned an unexpected content block.")

            text = block.get("text")
            if not isinstance(text, str):
                raise ValueError("Anthropic returned invalid analysis text.")

            output_text.append(text)

        if len(output_text) != 1 or not output_text[0].strip():
            raise ValueError("Anthropic returned no unambiguous analysis text.")

        try:
            AIAnalysisResult.model_validate_json(output_text[0])
        except (ValidationError, ValueError):
            raise ValueError(
                "Anthropic returned analysis that violates the PHYLON contract."
            ) from None

        return AIProviderResponse(
            provider=self.provider_name,
            model=self.model_name,
            content=output_text[0],
        )
