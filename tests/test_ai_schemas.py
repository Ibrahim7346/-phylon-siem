from copy import deepcopy

import pytest
from pydantic import ValidationError

from engine.ai.schemas import (
    AIAnalysisResult,
    EvidenceReference,
)


@pytest.fixture
def valid_result():
    return {
        "summary": "Suspicious login activity.",
        "findings": [{
            "title": "Repeated failures",
            "description": "Several failed logins were observed.",
            "severity": "high",
            "confidence": "medium",
            "evidence_references": [{
                "evidence_type": "event",
                "evidence_id": "event-001",
            }],
        }],
        "uncertainties": ["Source attribution is not established."],
        "recommended_steps": ["Review the affected account's login history."],
    }


def test_valid_analysis_result_is_accepted(valid_result):
    result = AIAnalysisResult.model_validate(valid_result)

    assert result.summary == valid_result["summary"]
    assert len(result.findings) == 1
    assert result.findings[0].evidence_references[0].evidence_id == "event-001"


def test_contracts_reject_unknown_fields():
    with pytest.raises(ValidationError):
        EvidenceReference(
            evidence_type="event",
            evidence_id="event-001",
            unexpected="value",
        )


def test_duplicate_evidence_references_are_rejected(valid_result):
    candidate = deepcopy(valid_result)
    candidate["findings"][0]["evidence_references"].append(
        {"evidence_type": "event", "evidence_id": "event-001"}
    )

    with pytest.raises(ValidationError):
        AIAnalysisResult.model_validate(candidate)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("summary", " "),
        ("summary", "x" * 4001),
        ("findings", []),
        ("uncertainties", [" "]),
        ("recommended_steps", [" "]),
    ],
)
def test_invalid_analysis_fields_are_rejected(valid_result, field, value):
    candidate = deepcopy(valid_result)
    candidate[field] = value

    with pytest.raises(ValidationError):
        AIAnalysisResult.model_validate(candidate)


def test_finding_description_length_is_bounded(valid_result):
    candidate = deepcopy(valid_result)
    candidate["findings"][0]["description"] = "x" * 2001

    with pytest.raises(ValidationError):
        AIAnalysisResult.model_validate(candidate)


def test_evidence_reference_rejects_blank_id():
    with pytest.raises(ValidationError):
        EvidenceReference(evidence_type="event", evidence_id=" ")


def test_finding_rejects_invalid_confidence(valid_result):
    candidate = deepcopy(valid_result)
    candidate["findings"][0]["confidence"] = "certain"

    with pytest.raises(ValidationError):
        AIAnalysisResult.model_validate(candidate)
