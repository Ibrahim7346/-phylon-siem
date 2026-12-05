from datetime import datetime, timedelta, timezone

from engine.detectors.windows_log_clearing import (
    detect_windows_log_clearing,
)
from engine.models.event import EventSeverity, SecurityEvent


def make_log_clear_event(
    event_id="windows-event-1102",
    action="security_log_cleared",
    windows_event_id=1102,
    host="DESKTOP-TEST",
    username="alice",
    source_type="windows",
    timestamp=None,
    channel="Security",
):
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp or datetime(
            2026, 11, 25, 10, 0, tzinfo=timezone.utc
        ),
        source_host=host,
        source_type=source_type,
        event_category="security",
        event_action=action,
        username=username,
        severity=EventSeverity.HIGH,
        attributes={
            "windows_event_id": windows_event_id,
            "channel": channel,
            "provider": "Microsoft-Windows-Eventlog",
        },
    )


def test_detects_security_audit_log_clearing():
    event = make_log_clear_event()

    detections = detect_windows_log_clearing([event])

    assert len(detections) == 1

    detection = detections[0]

    assert detection.rule_id == "PHY-WIN-LOG-001"
    assert detection.title == "Windows Event Log Cleared"
    assert detection.severity == EventSeverity.HIGH
    assert detection.source_host == "DESKTOP-TEST"
    assert detection.username == "alice"
    assert detection.event_category == "security"
    assert detection.event_action == "security_log_cleared"
    assert detection.event_count == 1
    assert detection.event_ids == ["windows-event-1102"]
    assert detection.attributes["windows_event_ids"] == [1102]


def test_detects_system_event_log_clearing():
    event = make_log_clear_event(
        event_id="windows-event-104",
        action="event_log_cleared",
        windows_event_id=104,
        username=None,
        channel="System",
    )

    detections = detect_windows_log_clearing([event])

    assert len(detections) == 1

    detection = detections[0]

    assert detection.event_action == "event_log_cleared"
    assert detection.severity == EventSeverity.HIGH
    assert detection.username is None
    assert detection.attributes["windows_event_ids"] == [104]
    assert detection.attributes["channels"] == ["System"]


def test_groups_events_by_host_and_action():
    start = datetime(2026, 11, 25, 10, 0, tzinfo=timezone.utc)

    events = [
        make_log_clear_event(
            event_id="event-1",
            timestamp=start,
        ),
        make_log_clear_event(
            event_id="event-2",
            timestamp=start + timedelta(seconds=30),
            username="bob",
        ),
        make_log_clear_event(
            event_id="event-3",
            action="event_log_cleared",
            windows_event_id=104,
            channel="System",
            timestamp=start + timedelta(seconds=60),
        ),
        make_log_clear_event(
            event_id="event-4",
            host="DESKTOP-OTHER",
            timestamp=start + timedelta(seconds=90),
        ),
    ]

    detections = detect_windows_log_clearing(events)

    assert len(detections) == 3

    security_detection = next(
        detection
        for detection in detections
        if detection.source_host == "DESKTOP-TEST"
        and detection.event_action == "security_log_cleared"
    )

    assert security_detection.event_count == 2
    assert security_detection.event_ids == ["event-1", "event-2"]
    assert security_detection.username is None
    assert security_detection.first_seen == start
    assert security_detection.last_seen == start + timedelta(seconds=30)


def test_ignores_non_windows_events():
    event = make_log_clear_event(source_type="linux")

    assert detect_windows_log_clearing([event]) == []


def test_ignores_unrelated_event_actions():
    event = make_log_clear_event(action="login_failed")

    assert detect_windows_log_clearing([event]) == []


def test_ignores_events_outside_security_category():
    event = make_log_clear_event()
    event.event_category = "system"

    assert detect_windows_log_clearing([event]) == []


def test_empty_batch_returns_no_detections():
    assert detect_windows_log_clearing([]) == []
