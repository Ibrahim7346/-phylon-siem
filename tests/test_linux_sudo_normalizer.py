from datetime import timezone

import pytest

from engine.models.event import EventSeverity
from engine.normalizers.linux_sudo import parse_linux_sudo_line


YEAR = 2026
LOG_TIMEZONE = timezone.utc


def make_log(message, timestamp="Nov 07 10:30:12"):
    return f"{timestamp} ubuntu sudo[1234]: {message}"


def parse(message, timestamp="Nov 07 10:30:12"):
    return parse_linux_sudo_line(
        make_log(message, timestamp),
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )


def test_normalizes_sudo_command():
    event = parse(
        "alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/apt update"
    )

    assert event is not None
    assert event.event_category == "privilege"
    assert event.event_action == "sudo_command"
    assert event.username == "alice"
    assert event.attributes["target_user"] == "root"
    assert event.attributes["command"] == "/usr/bin/apt update"
    assert event.attributes["terminal"] == "pts/0"
    assert event.attributes["working_directory"] == "/home/alice"
    assert event.process_name == "sudo"
    assert event.severity == EventSeverity.INFO


def test_normalizes_sudo_authentication_failure():
    event = parse(
        "pam_unix(sudo:auth): authentication failure; "
        "logname=alice uid=1000 euid=0 tty=/dev/pts/0 "
        "ruser=alice rhost= user=alice"
    )

    assert event is not None
    assert event.event_action == "sudo_authentication_failed"
    assert event.username == "alice"
    assert event.attributes["target_user"] == "alice"
    assert event.severity == EventSeverity.MEDIUM


def test_normalizes_sudoers_denial():
    event = parse(
        "alice : user NOT in sudoers ; "
        "TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
        "COMMAND=/usr/bin/id"
    )

    assert event is not None
    assert event.event_action == "sudo_access_denied"
    assert event.username == "alice"
    assert event.severity == EventSeverity.MEDIUM


@pytest.mark.parametrize(
    ("state", "expected_action"),
    [
        ("opened", "sudo_session_opened"),
        ("closed", "sudo_session_closed"),
    ],
)
def test_normalizes_sudo_session_events(state, expected_action):
    event = parse(
        f"pam_unix(sudo:session): session {state} "
        "for user root(uid=0) by alice(uid=1000)"
    )

    assert event is not None
    assert event.event_action == expected_action
    assert event.username == "alice"
    assert event.attributes["target_user"] == "root"


def test_supports_iso_timestamp():
    event = parse(
        "alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/id",
        timestamp="2026-11-07T10:30:12+01:00",
    )

    assert event is not None
    assert event.timestamp.utcoffset().total_seconds() == 3600


def test_preserves_raw_log_and_process_id():
    line = make_log(
        "alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/id"
    )

    event = parse_linux_sudo_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert event is not None
    assert event.attributes["raw_log"] == line
    assert event.attributes["process_id"] == "1234"


def test_event_id_is_deterministic():
    line = make_log(
        "alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/id"
    )

    first = parse_linux_sudo_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )
    second = parse_linux_sudo_line(
        line,
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    )

    assert first is not None
    assert second is not None
    assert first.event_id == second.event_id


def test_ignores_unrelated_and_malformed_entries():
    assert parse_linux_sudo_line(
        "This is not a valid log entry",
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    ) is None

    assert parse_linux_sudo_line(
        "Nov 07 10:30:12 ubuntu sshd[1234]: Accepted password",
        year=YEAR,
        log_timezone=LOG_TIMEZONE,
    ) is None

    assert parse("unrecognized sudo message") is None


def test_rejects_missing_timezone():
    with pytest.raises(ValueError, match="log_timezone"):
        parse_linux_sudo_line(
            make_log("unrecognized sudo message"),
            year=YEAR,
            log_timezone=None,
        )
