"""Provider-independent interface for AI analysis adapters."""

from typing import Protocol

from pydantic import Field

from engine.ai.schemas import AIContract, IncidentEvidenceSnapshot


class AIProviderResponse(AIContract):
    """Bounded response returned by an AI provider adapter."""

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=65536)


class AIProvider(Protocol):
    """Asynchronous, read-only AI provider contract."""

    @property
    def provider_name(self) -> str:
        """Return the configured provider identity."""
        ...

    @property
    def model_name(self) -> str:
        """Return the configured model identity."""
        ...

    async def analyze(
        self,
        snapshot: IncidentEvidenceSnapshot,
    ) -> AIProviderResponse:
        """Analyze supplied evidence and return structured response content."""
        ...
