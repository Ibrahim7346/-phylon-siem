import asyncio
import api.services.ai_analysis as ai_analysis_service
import json

import pytest

from api.services.ai_analysis import (
    AIAnalysisExecution,
    AIAnalysisValidationError,
    FAILURE_INVALID_RESPONSE,
    FAILURE_PROVIDER_TIMEOUT,
    FAILURE_PROVIDER_UNAVAILABLE,
    execute_ai_analysis,
    persist_ai_analysis,
    validate_analysis_result,
)
from api.services.ai_evidence import build_incident_evidence_snapshot
from engine.ai.providers.base import AIProviderResponse
from engine.database.models import AIAnalysisRecord, AnalystUser
from tests.test_ai_evidence import incident_detail


def make_provider_response(snapshot):
    return json.dumps({
        "summary": "Multiple suspicious authentication events were detected.",
        "findings": [{
            "title": "Repeated authentication failures",
            "description": "The evidence shows repeated failed authentication attempts.",
            "severity": "high",
            "confidence": "high",
            "evidence_references": [{
                "evidence_type": "event",
                "evidence_id": snapshot.events[0].event_id,
            }, {
                "evidence_type": "detection",
                "evidence_id": snapshot.detections[0].detection_id,
            }],
        }],
        "uncertainties": ["The identity of the actor is not established."],
        "recommended_steps": ["Review the affected account."],
    })


def test_accepts_valid_evidence_grounded_result(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    result = validate_analysis_result(
        make_provider_response(snapshot),
        snapshot,
    )

    assert result.findings[0].confidence == "high"
    assert len(result.findings[0].evidence_references) == 2


def test_rejects_malformed_provider_json(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(AIAnalysisValidationError):
        validate_analysis_result("{invalid json", snapshot)


def test_rejects_fabricated_evidence_reference(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    payload = json.loads(make_provider_response(snapshot))
    payload["findings"][0]["evidence_references"][0]["evidence_id"] = (
        "fabricated-event-id"
    )

    with pytest.raises(AIAnalysisValidationError):
        validate_analysis_result(json.dumps(payload), snapshot)


def test_rejects_oversized_provider_response(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    with pytest.raises(AIAnalysisValidationError, match="size limit"):
        validate_analysis_result("x" * 65537, snapshot)



class FakeAIProvider:
    provider_name = "test-provider"
    model_name = "test-model"

    def __init__(self, response=None, error=None, delay=0):
        self.response = response
        self.error = error
        self.delay = delay

    async def analyze(self, snapshot):
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.response


def test_executes_valid_provider_analysis(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(
        response=AIProviderResponse(
            provider="test-provider",
            model="test-model",
            content=make_provider_response(snapshot),
        )
    )

    execution = asyncio.run(execute_ai_analysis(provider, snapshot))

    assert execution.provider == "test-provider"
    assert execution.model == "test-model"
    assert execution.result is not None
    assert execution.failure_code is None


def test_ollama_receives_extended_default_timeout(
    incident_detail,
    monkeypatch,
):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(
        response=AIProviderResponse(
            provider="ollama",
            model="test-model",
            content=make_provider_response(snapshot),
        )
    )
    provider.provider_name = "ollama"

    observed = []
    real_timeout = asyncio.timeout

    def capture_timeout(seconds):
        observed.append(seconds)
        return real_timeout(seconds)

    monkeypatch.setattr(
        ai_analysis_service,
        "timeout",
        capture_timeout,
    )

    execution = asyncio.run(execute_ai_analysis(provider, snapshot))

    assert observed == [315]
    assert execution.result is not None


def test_external_provider_keeps_standard_default_timeout(
    incident_detail,
    monkeypatch,
):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(
        response=AIProviderResponse(
            provider="test-provider",
            model="test-model",
            content=make_provider_response(snapshot),
        )
    )

    observed = []
    real_timeout = asyncio.timeout

    def capture_timeout(seconds):
        observed.append(seconds)
        return real_timeout(seconds)

    monkeypatch.setattr(
        ai_analysis_service,
        "timeout",
        capture_timeout,
    )

    execution = asyncio.run(execute_ai_analysis(provider, snapshot))

    assert observed == [30]
    assert execution.result is not None


def test_records_provider_timeout(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(
        delay=1.1,
    )

    execution = asyncio.run(
        execute_ai_analysis(provider, snapshot, timeout_seconds=1)
    )

    assert execution.result is None
    assert execution.failure_code == FAILURE_PROVIDER_TIMEOUT


def test_records_provider_exception(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(error=RuntimeError("private provider error"))

    execution = asyncio.run(execute_ai_analysis(provider, snapshot))

    assert execution.result is None
    assert execution.failure_code == FAILURE_PROVIDER_UNAVAILABLE


def test_rejects_provider_identity_mismatch(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider(
        response=AIProviderResponse(
            provider="another-provider",
            model="test-model",
            content=make_provider_response(snapshot),
        )
    )

    execution = asyncio.run(execute_ai_analysis(provider, snapshot))

    assert execution.result is None
    assert execution.failure_code == FAILURE_INVALID_RESPONSE


def test_rejects_invalid_timeout_configuration(incident_detail):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    provider = FakeAIProvider()

    with pytest.raises(ValueError, match="positive integer"):
        asyncio.run(
            execute_ai_analysis(provider, snapshot, timeout_seconds=0)
        )


def test_persists_successful_analysis(incident_detail, session_factory):
    snapshot = build_incident_evidence_snapshot(incident_detail)
    result = validate_analysis_result(
        make_provider_response(snapshot),
        snapshot,
    )

    with session_factory() as session:
        analyst = session.query(AnalystUser).filter_by(
            username="api.reader"
        ).one()

        record = persist_ai_analysis(
            session,
            incident_id=snapshot.incident.incident_id,
            requested_by_user_id=analyst.user_id,
            snapshot=snapshot,
            execution=AIAnalysisExecution(
                provider="test-provider",
                model="test-model",
                result=result,
                failure_code=None,
            ),
        )

        assert record.status == "succeeded"
        assert record.result is not None
        assert record.failure_code is None
        assert len(record.evidence_snapshot_hash) == 64
        assert record.evidence_snapshot == snapshot.model_dump(mode="json")


def test_persists_failed_analysis(incident_detail, session_factory):
    snapshot = build_incident_evidence_snapshot(incident_detail)

    with session_factory() as session:
        analyst = session.query(AnalystUser).filter_by(
            username="api.reader"
        ).one()

        record = persist_ai_analysis(
            session,
            incident_id=snapshot.incident.incident_id,
            requested_by_user_id=analyst.user_id,
            snapshot=snapshot,
            execution=AIAnalysisExecution(
                provider="test-provider",
                model="test-model",
                result=None,
                failure_code=FAILURE_PROVIDER_TIMEOUT,
            ),
        )

        assert record.status == "failed"
        assert record.result is None
        assert record.failure_code == FAILURE_PROVIDER_TIMEOUT


def test_ai_analysis_records_are_immutable(
    incident_detail,
    session_factory,
):
    from sqlalchemy import delete, update
    from sqlalchemy.exc import IntegrityError

    snapshot = build_incident_evidence_snapshot(incident_detail)
    result = validate_analysis_result(
        make_provider_response(snapshot),
        snapshot,
    )

    with session_factory() as session:
        analyst = session.query(AnalystUser).filter_by(
            username="api.reader"
        ).one()

        record = persist_ai_analysis(
            session,
            incident_id=snapshot.incident.incident_id,
            requested_by_user_id=analyst.user_id,
            snapshot=snapshot,
            execution=AIAnalysisExecution(
                provider="test-provider",
                model="test-model",
                result=result,
                failure_code=None,
            ),
        )
        analysis_id = record.analysis_id

        with pytest.raises(IntegrityError):
            session.execute(
                update(AIAnalysisRecord)
                .where(AIAnalysisRecord.analysis_id == analysis_id)
                .values(model="tampered-model")
            )
        session.rollback()

        with pytest.raises(IntegrityError):
            session.execute(
                delete(AIAnalysisRecord).where(
                    AIAnalysisRecord.analysis_id == analysis_id
                )
            )
        session.rollback()
