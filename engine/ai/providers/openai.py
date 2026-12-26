"""OpenAI Responses API adapter for PHYLON incident analysis."""

import json
import os
from typing import Any

from engine.ai.prompts.incident_analysis import (
    build_incident_analysis_messages,
)
from engine.ai.providers.base import AIProviderResponse
from engine.ai.providers.http import AIHTTPTransport
from engine.ai.schemas import IncidentEvidenceSnapshot


OPENAI_ENDPOINT = "https://api.openai.com/v1/responses"
OPENAI_HOST = "api.openai.com"
OPENAI_API_KEY_ENV = "PHYLON_OPENAI_API_KEY"
OPENAI_MODEL_ENV = "PHYLON_OPENAI_MODEL"


class OpenAIProvider:
    """Read-only incident analysis using OpenAI's Responses API."""

    provider_name = "openai"

    def __init__(
        self,
        *,
        model_name: str | None = None,
        api_key: str | None = None,
        http_transport: AIHTTPTransport | None = None,
    ):
        resolved_key = api_key if api_key is not None else os.environ.get(OPENAI_API_KEY_ENV)
        resolved_model = model_name if model_name is not None else os.environ.get(OPENAI_MODEL_ENV)

        if not isinstance(resolved_key, str) or not resolved_key.strip():
            raise ValueError("OpenAI API key is not configured.")

        if (
            not isinstance(resolved_model, str)
            or not resolved_model.strip()
            or len(resolved_model.strip()) > 128
        ):
            raise ValueError("A valid OpenAI model name is required.")

        self._api_key = resolved_key.strip()
        self.model_name = resolved_model.strip()
        self.http_transport = http_transport or AIHTTPTransport(
            allowed_hosts={OPENAI_HOST}
        )

    async def analyze(
        self,
        snapshot: IncidentEvidenceSnapshot,
    ) -> AIProviderResponse:
        messages = build_incident_analysis_messages(snapshot)

        payload: dict[str, Any] = {
            "model": self.model_name,
            "input": messages,
            "store": False,
            "tools": [],
            "text": {
                "format": {
                    "type": "json_object",
                }
            },
        }

        response_bytes = await self.http_transport.post_json(
            OPENAI_ENDPOINT,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            payload=payload,
        )

        try:
            response = json.loads(response_bytes)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("OpenAI returned an invalid response.") from None

        if not isinstance(response, dict) or response.get("status") != "completed":
            raise ValueError("OpenAI did not complete the analysis response.")

        output = response.get("output")
        if not isinstance(output, list):
            raise ValueError("OpenAI returned an invalid output structure.")

        output_text = []

        for item in output:
            if not isinstance(item, dict):
                raise ValueError("OpenAI returned an invalid output item.")
            if item.get("type") != "message" or item.get("role") != "assistant":
                continue

            content_items = item.get("content")
            if not isinstance(content_items, list):
                raise ValueError("OpenAI returned invalid message content.")

            for content in content_items:
                if not isinstance(content, dict):
                    raise ValueError("OpenAI returned an invalid content item.")

                if content.get("type") == "refusal":
                    raise ValueError("OpenAI refused the analysis request.")

                if content.get("type") == "output_text":
                    text = content.get("text")
                    if isinstance(text, str):
                        output_text.append(text)

        if len(output_text) != 1 or not output_text[0].strip():
            raise ValueError("OpenAI returned no unambiguous analysis text.")

        return AIProviderResponse(
            provider=self.provider_name,
            model=self.model_name,
            content=output_text[0],
        )
