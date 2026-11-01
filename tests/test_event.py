import pytest

from pydantic import ValidationError

from engine.models.event import SecurityEvent, EventSeverity


def sample_event():
    return {
        "event_id": "test-event-001",
        "timestamp": "2026-11-01T10:30:00+01:00",
        "source_host": "ubuntu-endpoint",
        "source_type": "linux",
        "event_category": "authentication",
        "event_action": "login_failed",
        "source_ip": "192.168.1.100",
        "username": "testuser",
        "severity": "medium",
        "rule_id": "PHY-AUTH-001",
        "attributes": {
            "authentication_method": "password"
        }
    }


def test_valid_security_event():
    event = SecurityEvent(**sample_event())

    assert event.event_id == "test-event-001"
    assert event.event_category == "authentication"
    assert event.severity == EventSeverity.MEDIUM


def test_invalid_ip_is_rejected():
    data = sample_event()
    data["source_ip"] = "not-an-ip-address"

    with pytest.raises(ValidationError):
        SecurityEvent(**data)


def test_timezone_is_required():
    data = sample_event()
    data["timestamp"] = "2026-11-01T10:30:00"

    with pytest.raises(ValidationError):
        SecurityEvent(**data)


def test_unknown_fields_are_rejected():
    data = sample_event()
    data["unexpected_field"] = "not allowed"

    with pytest.raises(ValidationError):
        SecurityEvent(**data)


def test_default_severity():
    data = sample_event()
    del data["severity"]

    event = SecurityEvent(**data)

    assert event.severity == EventSeverity.INFO


def test_event_serialization():
    event = SecurityEvent(**sample_event())
    result = event.model_dump(mode="json")

    assert result["event_id"] == "test-event-001"
    assert result["source_ip"] == "192.168.1.100"
