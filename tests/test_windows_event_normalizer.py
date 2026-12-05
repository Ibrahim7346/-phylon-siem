import pytest

from engine.models.event import EventSeverity
from engine.normalizers.windows_event import (
    parse_windows_event,
    parse_windows_event_json,
)


def make_record(event_id=4624, **overrides):
    record = {
        "computer": "DESKTOP-TEST",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_id": event_id,
        "record_id": 12345,
        "version": 2,
        "time_created_utc": "2026-11-23T10:30:00.000Z",
        "data": {
            "TargetUserName": "alice",
            "IpAddress": "192.168.1.20",
            "IpPort": "54321",
            "LogonType": "3",
        },
        "message": "A user successfully logged on.",
    }
    record.update(overrides)
    return record


def test_normalizes_successful_logon():
    event = parse_windows_event(make_record())

    assert event is not None
    assert event.source_type == "windows"
    assert event.source_host == "DESKTOP-TEST"
    assert event.event_category == "authentication"
    assert event.event_action == "login_success"
    assert event.username == "alice"
    assert str(event.source_ip) == "192.168.1.20"
    assert event.source_port == 54321
    assert event.severity == EventSeverity.INFO
    assert event.raw_event_reference == "Security:12345"
    assert event.attributes["event_data"]["LogonType"] == "3"


def test_normalizes_failed_logon():
    record = make_record(event_id=4625)
    event = parse_windows_event(record)

    assert event is not None
    assert event.event_action == "login_failed"
    assert event.severity == EventSeverity.MEDIUM


def test_normalizes_process_creation():
    record = make_record(
        event_id=4688,
        data={
            "SubjectUserName": "alice",
            "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
            "ParentProcessName": "C:\\Windows\\explorer.exe",
            "CommandLine": "cmd.exe",
        },
    )

    event = parse_windows_event(record)

    assert event is not None
    assert event.event_category == "process"
    assert event.event_action == "process_created"
    assert event.process_name == "C:\\Windows\\System32\\cmd.exe"
    assert event.attributes["event_data"]["CommandLine"] == "cmd.exe"


def test_system_event_requires_matching_provider_and_channel():
    record = make_record(
        event_id=7045,
        channel="System",
        provider="Service Control Manager",
        data={
            "ServiceName": "ExampleService",
            "ImagePath": "C:\\Example\\service.exe",
            "StartType": "demand start",
        },
    )

    event = parse_windows_event(record)

    assert event is not None
    assert event.event_category == "service"
    assert event.event_action == "service_installed"
    assert event.process_name == "C:\\Example\\service.exe"



def test_normalizes_security_audit_log_cleared():
    record = make_record(
        event_id=1102,
        provider="Microsoft-Windows-Eventlog",
        data={
            "SubjectUserName": "alice",
            "SubjectDomainName": "DESKTOP-TEST",
        },
        message="The audit log was cleared.",
    )

    event = parse_windows_event(record)

    assert event is not None
    assert event.event_category == "security"
    assert event.event_action == "security_log_cleared"
    assert event.severity == EventSeverity.HIGH
    assert event.username == "alice"
    assert event.attributes["windows_event_id"] == 1102


def test_normalizes_system_event_log_cleared():
    record = make_record(
        event_id=104,
        channel="System",
        provider="Microsoft-Windows-Eventlog",
        data={
            "SubjectUserName": "SYSTEM",
            "Channel": "Security",
        },
        message="The Security log file was cleared.",
    )

    event = parse_windows_event(record)

    assert event is not None
    assert event.event_category == "security"
    assert event.event_action == "event_log_cleared"
    assert event.severity == EventSeverity.HIGH
    assert event.attributes["windows_event_id"] == 104


def test_log_clear_events_require_matching_provider():
    security_record = make_record(
        event_id=1102,
        provider="Unrelated-Provider",
    )
    system_record = make_record(
        event_id=104,
        channel="System",
        provider="Unrelated-Provider",
    )

    assert parse_windows_event(security_record) is None
    assert parse_windows_event(system_record) is None


def test_ignores_event_id_from_unrelated_provider():
    record = make_record(
        event_id=7045,
        channel="System",
        provider="Unrelated-Provider",
    )

    assert parse_windows_event(record) is None


def test_ignores_security_event_from_wrong_provider():
    record = make_record(provider="Unrelated-Provider")

    assert parse_windows_event(record) is None


def test_placeholder_ip_and_invalid_port_become_none():
    record = make_record(
        data={
            "TargetUserName": "alice",
            "IpAddress": "-",
            "IpPort": "0",
        }
    )

    event = parse_windows_event(record)

    assert event is not None
    assert event.source_ip is None
    assert event.source_port is None


def test_event_id_is_stable_from_windows_record_identity():
    record = make_record()

    first = parse_windows_event(record)
    second = parse_windows_event(record)

    assert first is not None
    assert second is not None
    assert first.event_id == second.event_id


def test_event_id_changes_when_record_id_changes():
    first = parse_windows_event(make_record(record_id=100))
    second = parse_windows_event(make_record(record_id=101))

    assert first is not None
    assert second is not None
    assert first.event_id != second.event_id


def test_rejects_timestamp_without_timezone():
    record = make_record(time_created_utc="2026-11-23T10:30:00")

    with pytest.raises(ValueError, match="timezone"):
        parse_windows_event(record)


def test_rejects_missing_required_fields():
    record = make_record()
    del record["record_id"]

    with pytest.raises(ValueError, match="record_id"):
        parse_windows_event(record)


def test_json_parser_rejects_malformed_json():
    with pytest.raises(ValueError, match="Malformed Windows event JSON"):
        parse_windows_event_json('{"event_id":')


def test_json_parser_ignores_blank_lines():
    assert parse_windows_event_json("") is None
    assert parse_windows_event_json("   ") is None
