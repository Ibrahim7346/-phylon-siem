from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from engine.models.detection import Detection
from engine.models.event import EventSeverity


TIMESTAMP = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)


def make_detection(**overrides):
    data = {
        "rule_id": "PHY-PROC-001",
        "title": "Suspicious Process Execution",
        "description": "A suspicious process was detected.",
        "severity": EventSeverity.HIGH,
        "first_seen": TIMESTAMP,
        "last_seen": TIMESTAMP,
        "event_count": 1,
        "event_ids": ["event-001"],
    }

    data.update(overrides)
    return Detection(**data)


def test_process_detection_without_ip_or_username():
    detection = make_detection(
        process_name="suspicious.exe",
        event_category="process",
        event_action="process_started",
    )

    assert detection.source_ip is None
    assert detection.username is None
    assert detection.process_name == "suspicious.exe"


def test_authentication_detection_remains_supported():
    detection = make_detection(
        rule_id="PHY-AUTH-001",
        title="Repeated Failed Authentication",
        source_ip="192.168.1.100",
        username="admin",
    )

    assert detection.source_ip == "192.168.1.100"
    assert detection.username == "admin"


def test_detection_supports_additional_attributes():
    detection = make_detection(
        attributes={
            "file_hash": "abc123",
            "risk_score": 85,
        }
    )

    assert detection.attributes["file_hash"] == "abc123"
    assert detection.attributes["risk_score"] == 85


def test_last_seen_cannot_precede_first_seen():
    earlier = datetime(2026, 10, 31, 10, 0, tzinfo=timezone.utc)

    with pytest.raises(ValidationError):
        make_detection(last_seen=earlier)


def test_timezone_is_required():
    naive_timestamp = datetime(2026, 11, 1, 10, 0)

    with pytest.raises(ValidationError):
        make_detection(first_seen=naive_timestamp)


def test_event_ids_cannot_be_empty():
    with pytest.raises(ValidationError):
        make_detection(event_ids=[])
