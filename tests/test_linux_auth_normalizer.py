from datetime import timezone

import pytest

from engine.detectors.brute_force import detect_brute_force
from engine.models.event import EventSeverity
from engine.normalizers.linux_auth import parse_linux_auth_line


YEAR = 2026
LOG_TIMEZONE = timezone.utc


def make_log(message, timestamp="Nov 07 10:30:12"):
    return (
        f"{timestamp} ubuntu sshd[1234]: {message}"
    )


def parse(message, timestamp="Nov 07 10:30:12"):
    return parse_linux_auth_line(
        make_log(message, timestamp),
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )


def test_normalizes_failed_password():
    event = parse(
        "Failed password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    assert event is not None
    assert event.event_category == "authentication"
    assert event.event_action == "login_failed"
    assert str(event.source_ip) == "192.168.1.100"
    assert event.source_port == 54321
    assert event.username == "admin"
    assert event.severity == EventSeverity.MEDIUM
    assert event.process_name == "sshd"


def test_normalizes_successful_password():
    event = parse(
        "Accepted password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    assert event is not None
    assert event.event_action == "login_success"
    assert event.severity == EventSeverity.INFO


def test_normalizes_invalid_user_attempt():
    event = parse(
        "Failed password for invalid user attacker "
        "from 192.168.1.100 port 54321 ssh2"
    )

    assert event is not None
    assert event.event_action == "login_failed"
    assert event.username == "attacker"
    assert str(event.source_ip) == "192.168.1.100"


def test_normalizes_invalid_user_message():
    event = parse(
        "Invalid user attacker from 192.168.1.100 port 54321"
    )

    assert event is not None
    assert event.event_action == "invalid_user"
    assert event.username == "attacker"
    assert event.severity == EventSeverity.LOW


def test_normalizes_public_key_failure():
    event = parse(
        "Failed publickey for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    assert event is not None
    assert event.event_action == "login_failed"
    assert event.attributes["authentication_method"] == "publickey"


def test_preserves_raw_log():
    line = make_log(
        "Failed password for admin from 192.168.1.100 port 54321 ssh2"
    )

    event = parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert event.attributes["raw_log"] == line
    assert event.attributes["process_id"] == "1234"


def test_event_id_is_deterministic():
    line = make_log(
        "Failed password for admin from 192.168.1.100 port 54321 ssh2"
    )

    first = parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )
    second = parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert first.event_id == second.event_id


def test_uses_supplied_year_for_leap_day():
    line = make_log(
        "Failed password for admin from 192.168.1.100 port 54321 ssh2",
        timestamp="Feb 29 10:30:12",
    )

    event = parse_linux_auth_line(
        line,
        year=2024,
        log_timezone=LOG_TIMEZONE,
    )

    assert event is not None
    assert event.timestamp.year == 2024


def test_ignores_non_ssh_process():
    line = (
        "Nov 07 10:30:12 ubuntu sudo[1234]: "
        "authentication failure"
    )

    assert parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    ) is None


def test_ignores_malformed_entries():
    assert parse_linux_auth_line(
        "This is not a valid authentication log",
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    ) is None


def test_rejects_missing_timezone():
    line = make_log(
        "Failed password for admin from 192.168.1.100 port 54321 ssh2"
    )

    with pytest.raises(ValueError, match="log_timezone"):
        parse_linux_auth_line(
            line,
            year=YEAR,
            log_timezone=None,
        )


def test_normalized_events_trigger_existing_brute_force_detector():
    events = []

    for index in range(5):
        timestamp = f"Nov 07 10:30:{index * 10:02d}"
        event = parse(
            f"Failed password for admin from 192.168.1.100 "
            f"port {54321 + index} ssh2",
            timestamp=timestamp,
        )
        events.append(event)

    detections = detect_brute_force(events)

    assert len(detections) == 1
    assert detections[0].rule_id == "PHY-AUTH-001"
    assert detections[0].username == "admin"
    assert detections[0].event_count == 5


def test_normalizes_iso_timestamp():
    line = (
        "2026-11-07T13:45:01.715795+01:00 "
        "ubuntu sshd[1234]: "
        "Failed password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    event = parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert event is not None
    assert event.event_action == "login_failed"
    assert event.timestamp.year == 2026
    assert event.timestamp.utcoffset().total_seconds() == 3600
    assert event.source_host == "ubuntu"
    assert event.username == "admin"


def test_iso_timestamp_preserves_fractional_seconds():
    line = (
        "2026-11-07T13:45:01.715795+01:00 "
        "ubuntu sshd[1234]: "
        "Accepted publickey for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    event = parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert event is not None
    assert event.event_action == "login_success"
    assert event.timestamp.microsecond == 715795


def test_ignores_non_ssh_iso_log_entries():
    line = (
        "2026-11-07T13:45:01.715795+01:00 "
        "ubuntu CRON[1234]: "
        "pam_unix(cron:session): session opened for user root"
    )

    assert parse_linux_auth_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    ) is None
