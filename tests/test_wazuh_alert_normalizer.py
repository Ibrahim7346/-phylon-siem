import json

import pytest

from engine.detectors.brute_force import detect_brute_force
from engine.detectors.sudo_authentication import (
    detect_sudo_authentication_failures,
)
from engine.detectors.windows_log_clearing import (
    detect_windows_log_clearing,
)
from engine.models.event import EventSeverity
from engine.normalizers.wazuh_alert import (
    parse_wazuh_alert,
    parse_wazuh_alert_json,
)


def make_alert(**overrides):
    record = {
        "timestamp": "2026-12-11T10:30:00.000+00:00",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "Multiple authentication failures",
            "groups": ["authentication_failed", "sshd"],
            "mitre": {
                "id": ["T1110"],
                "tactic": ["Credential Access"],
            },
        },
        "agent": {
            "id": "001",
            "name": "ubuntu-endpoint",
            "ip": "192.168.1.20",
        },
        "manager": {"name": "wazuh-manager"},
        "id": "1765449000.123456",
        "decoder": {"name": "sshd"},
        "data": {
            "srcip": "203.0.113.10",
            "srcuser": "admin",
        },
        "location": "/var/log/auth.log",
        "full_log": "Failed password for admin",
    }
    record.update(overrides)
    return record


def test_normalizes_wazuh_alert():
    event = parse_wazuh_alert(make_alert())

    assert event.source_type == "wazuh"
    assert event.source_host == "ubuntu-endpoint"
    assert event.event_category == "wazuh_alert"
    assert event.event_action == "alert_generated"
    assert event.rule_id == "5710"
    assert event.raw_event_reference == "1765449000.123456"
    assert event.severity == EventSeverity.HIGH
    assert event.attributes["wazuh_manager"] == "wazuh-manager"
    assert event.attributes["wazuh_rule_level"] == 10
    assert event.attributes["wazuh_rule_groups"] == [
        "authentication_failed",
        "sshd",
    ]
    assert event.attributes["wazuh_data"]["srcip"] == "203.0.113.10"


def test_event_id_is_deterministic():
    first = parse_wazuh_alert(make_alert())
    second = parse_wazuh_alert(make_alert())

    assert first.event_id == second.event_id


def test_event_id_is_namespaced_by_manager():
    first = parse_wazuh_alert(make_alert())
    second = parse_wazuh_alert(
        make_alert(manager={"name": "another-manager"})
    )

    assert first.event_id != second.event_id


def test_event_id_falls_back_to_record_hash_without_alert_id():
    record = make_alert()
    del record["id"]

    first = parse_wazuh_alert(record)
    second = parse_wazuh_alert(record)

    assert first.event_id == second.event_id


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (0, EventSeverity.INFO),
        (2, EventSeverity.INFO),
        (3, EventSeverity.LOW),
        (4, EventSeverity.LOW),
        (5, EventSeverity.MEDIUM),
        (7, EventSeverity.MEDIUM),
        (8, EventSeverity.HIGH),
        (11, EventSeverity.HIGH),
        (12, EventSeverity.CRITICAL),
        (15, EventSeverity.CRITICAL),
    ],
)
def test_maps_wazuh_rule_level(level, expected):
    event = parse_wazuh_alert(
        make_alert(rule={
            "id": "1000",
            "level": level,
            "description": "Test alert",
        })
    )

    assert event.severity == expected
    assert event.attributes["wazuh_rule_level"] == level


def test_accepts_timezone_aware_timestamp():
    event = parse_wazuh_alert(
        make_alert(timestamp="2026-12-11T11:30:00+01:00")
    )

    assert event.timestamp.utcoffset().total_seconds() == 3600


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("timestamp", "2026-12-11T10:30:00", "timezone"),
        ("timestamp", "not-a-timestamp", "timestamp"),
        ("rule", None, "rule"),
        ("agent", None, "agent"),
        ("id", True, "id"),
    ],
)
def test_rejects_invalid_required_or_identity_fields(
    field,
    value,
    message,
):
    record = make_alert()
    record[field] = value

    with pytest.raises(ValueError, match=message):
        parse_wazuh_alert(record)


@pytest.mark.parametrize("level", [-1, 16, True, "10", None])
def test_rejects_invalid_rule_level(level):
    record = make_alert()
    record["rule"]["level"] = level

    with pytest.raises(ValueError, match="rule.level"):
        parse_wazuh_alert(record)


def test_rejects_missing_rule_description():
    record = make_alert()
    del record["rule"]["description"]

    with pytest.raises(ValueError, match="rule.description"):
        parse_wazuh_alert(record)


def test_json_parser_normalizes_valid_json():
    line = json.dumps(make_alert())

    event = parse_wazuh_alert_json(line)

    assert event.source_type == "wazuh"
    assert event.rule_id == "5710"


def test_json_parser_rejects_malformed_json():
    with pytest.raises(ValueError, match="Malformed Wazuh alert JSON"):
        parse_wazuh_alert_json('{"timestamp":')


@pytest.mark.parametrize("line", ["", "   ", "[]", '"text"', "null"])
def test_json_parser_rejects_blank_or_non_object_records(line):
    with pytest.raises(ValueError):
        parse_wazuh_alert_json(line)


def test_wazuh_alerts_do_not_trigger_existing_source_specific_detectors():
    events = [
        parse_wazuh_alert(make_alert()),
        parse_wazuh_alert(
            make_alert(
                rule={
                    "id": "5710",
                    "level": 10,
                    "description": "Repeated sudo failures",
                },
                agent={"id": "002", "name": "linux-host"},
                data={"srcuser": "admin"},
            )
        ),
        parse_wazuh_alert(
            make_alert(
                rule={
                    "id": "60106",
                    "level": 12,
                    "description": "Windows event log cleared",
                },
                agent={"id": "003", "name": "windows-host"},
            )
        ),
    ]

    assert detect_brute_force(events) == []
    assert detect_sudo_authentication_failures(events) == []
    assert detect_windows_log_clearing(events) == []
