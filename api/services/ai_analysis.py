"""Provider-independent validation and execution for AI analysis."""

import logging
from sqlalchemy.orm import Session
from engine.ai.prompts.incident_analysis import AI_PROMPT_VERSION

from api.services.ai_evidence import hash_incident_evidence_snapshot
from engine.database.models import AIAnalysisRecord

from asyncio import timeout
from dataclasses import dataclass

from engine.ai.providers.base import AIProvider, AIProviderResponse
from engine.ai.schemas import (
    AIAnalysisResult,
    IncidentEvidenceSnapshot,
)


logger = logging.getLogger(__name__)


class AIAnalysisValidationError(ValueError):
    """Raised when provider output fails PHYLON validation."""


def validate_analysis_result(
    content: str,
    snapshot: IncidentEvidenceSnapshot,
) -> AIAnalysisResult:
    """Validate structured provider output against PHYLON contracts."""
    if not isinstance(content, str) or not content:
        raise AIAnalysisValidationError("Provider response is empty.")

    if len(content.encode("utf-8")) > 65536:
        raise AIAnalysisValidationError("Provider response exceeds size limit.")

    try:
        result = AIAnalysisResult.model_validate_json(content)
    except (ValueError, TypeError):
        raise AIAnalysisValidationError(
            "Provider response does not match the analysis contract."
        ) from None

    valid_references = {
        ("event", event.event_id)
        for event in snapshot.events
    }
    valid_references.update(
        ("detection", detection.detection_id)
        for detection in snapshot.detections
    )

    for finding in result.findings:
        for reference in finding.evidence_references:
            key = (reference.evidence_type, reference.evidence_id)
            if key not in valid_references:
                raise AIAnalysisValidationError(
                    "Provider referenced evidence outside the supplied snapshot."
                )

    return result


AI_PROVIDER_TIMEOUT_SECONDS = 30
AI_OLLAMA_TIMEOUT_SECONDS = 315

FAILURE_PROVIDER_TIMEOUT = "provider_timeout"
FAILURE_PROVIDER_UNAVAILABLE = "provider_unavailable"
FAILURE_INVALID_RESPONSE = "invalid_provider_response"


@dataclass(frozen=True)
class AIAnalysisExecution:
    provider: str
    model: str
    result: AIAnalysisResult | None
    failure_code: str | None


async def execute_ai_analysis(
    provider: AIProvider,
    snapshot: IncidentEvidenceSnapshot,
    *,
    timeout_seconds: int | None = None,
) -> AIAnalysisExecution:
    """Execute bounded provider analysis and validate its response."""
    provider_name = provider.provider_name
    model_name = provider.model_name

    if timeout_seconds is None:
        timeout_seconds = (
            AI_OLLAMA_TIMEOUT_SECONDS
            if provider_name == "ollama"
            else AI_PROVIDER_TIMEOUT_SECONDS
        )

    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or timeout_seconds <= 0
    ):
        raise ValueError("AI provider timeout must be a positive integer.")

    if (
        not isinstance(provider_name, str)
        or not 1 <= len(provider_name) <= 64
        or not isinstance(model_name, str)
        or not 1 <= len(model_name) <= 128
    ):
        raise ValueError("AI provider identity is invalid.")

    try:
        async with timeout(timeout_seconds):
            response = await provider.analyze(snapshot)

    except TimeoutError:
        return AIAnalysisExecution(
            provider=provider_name,
            model=model_name,
            result=None,
            failure_code=FAILURE_PROVIDER_TIMEOUT,
        )

    except Exception as exc:
        allowed_reason_codes = {
            "invalid_model",
            "request_too_large",
            "http_status",
            "response_too_large",
            "invalid_json",
            "invalid_response_shape",
            "unexpected_model",
            "incomplete_response",
            "missing_message",
            "invalid_role",
            "invalid_content",
            "http_model_unavailable",
            "http_context_limit",
            "http_format_rejected",
            "http_request_rejected",
            "http_unclassified",
        }
        reason_code = getattr(exc, "reason_code", None)
        if reason_code not in allowed_reason_codes:
            reason_code = "provider_error"

        http_status = getattr(exc, "http_status", None)
        if not isinstance(http_status, int) or not 100 <= http_status <= 599:
            http_status = "not_applicable"

        logger.warning(
            "AI provider execution failed: provider=%s exception_type=%s reason_code=%s http_status=%s",
            provider_name,
            type(exc).__name__,
            reason_code,
            http_status,
        )
        return AIAnalysisExecution(
            provider=provider_name,
            model=model_name,
            result=None,
            failure_code=FAILURE_PROVIDER_UNAVAILABLE,
        )

    if not isinstance(response, AIProviderResponse):
        return AIAnalysisExecution(
            provider=provider_name,
            model=model_name,
            result=None,
            failure_code=FAILURE_INVALID_RESPONSE,
        )

    if (
        response.provider != provider_name
        or response.model != model_name
    ):
        return AIAnalysisExecution(
            provider=provider_name,
            model=model_name,
            result=None,
            failure_code=FAILURE_INVALID_RESPONSE,
        )

    try:
        result = validate_analysis_result(response.content, snapshot)
    except AIAnalysisValidationError:
        return AIAnalysisExecution(
            provider=provider_name,
            model=model_name,
            result=None,
            failure_code=FAILURE_INVALID_RESPONSE,
        )

    return AIAnalysisExecution(
        provider=provider_name,
        model=model_name,
        result=result,
        failure_code=None,
    )


def persist_ai_analysis(
    session: Session,
    *,
    incident_id: str,
    requested_by_user_id: str,
    snapshot: IncidentEvidenceSnapshot,
    execution: AIAnalysisExecution,
) -> AIAnalysisRecord:
    """Persist an immutable successful or failed AI analysis."""
    if incident_id != snapshot.incident.incident_id:
        raise ValueError("Analysis incident does not match its evidence.")

    if not isinstance(requested_by_user_id, str) or not requested_by_user_id:
        raise ValueError("Requesting analyst identity is required.")

    if (
        not isinstance(execution.provider, str)
        or not 1 <= len(execution.provider) <= 64
        or not isinstance(execution.model, str)
        or not 1 <= len(execution.model) <= 128
    ):
        raise ValueError("AI provider identity is invalid.")

    succeeded = execution.result is not None

    if succeeded:
        if execution.failure_code is not None:
            raise ValueError("AI analysis execution state is inconsistent.")
        result = execution.result.model_dump(mode="json")
    else:
        if execution.failure_code not in {
            FAILURE_PROVIDER_TIMEOUT,
            FAILURE_PROVIDER_UNAVAILABLE,
            FAILURE_INVALID_RESPONSE,
        }:
            raise ValueError("AI analysis failure code is invalid.")
        result = None

    record = AIAnalysisRecord(
        incident_id=incident_id,
        requested_by_user_id=requested_by_user_id,
        provider=execution.provider,
        model=execution.model,
        prompt_version=AI_PROMPT_VERSION,
        evidence_snapshot_version=snapshot.snapshot_version,
        evidence_snapshot=snapshot.model_dump(mode="json"),
        evidence_snapshot_hash=hash_incident_evidence_snapshot(snapshot),
        result=result,
        status="succeeded" if succeeded else "failed",
        failure_code=execution.failure_code,
    )

    try:
        session.add(record)
        session.commit()
        session.refresh(record)
    except Exception:
        session.rollback()
        raise

    return record
