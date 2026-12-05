from datetime import datetime, timedelta, timezone

import pytest

from engine.detectors.sudo_authentication import (
    detect_sudo_authentication_failures,
)
from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent


def make_event(
    event_id,
    timestamp,
    source_host="ubuntu-endpoint",
    username="alice",
    source_type="linux",
    category="privilege",
    action="sudo_authentication_failed",
):
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_host=source_host,
        source_type=source_type,
        event_category=category,
        event_action=action,
        username=username,
        process_name="sudo",
        severity=EventSeverity.MEDIUM,
    )


def make_failures(count=5, interval=30, **kwargs):
    start = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    return [
        make_event(
            event_id=f"sudo-failure-{i}",
            timestamp=start + timedelta(seconds=i * interval),
            **kwargs,
        )
        for i in range(count)
    ]


def test_detects_repeated_sudo_authentication_failures():
    detections = detect_sudo_authentication_failures(
        make_failures()
    )

    assert len(detections) == 1

    detection = detections[0]

    assert detection.rule_id == "PHY-LINUX-SUDO-001"
    assert detection.title == "Repeated Sudo Authentication Failures"
    assert detection.severity == EventSeverity.HIGH
    assert detection.source_host == "ubuntu-endpoint"
    assert detection.username == "alice"
    assert detection.process_name == "sudo"
    assert detection.event_category == "privilege"
    assert detection.event_action == "sudo_authentication_failed"
    assert detection.event_count == 5


def test_does_not_detect_below_threshold():
    assert detect_sudo_authentication_failures(
        make_failures(count=4)
    ) == []


def test_does_not_detect_attempts_outside_window():
    events = make_failures(count=5, interval=100)

    assert detect_sudo_authentication_failures(
        events,
        threshold=5,
        window_seconds=300,
    ) == []


def test_separates_different_hosts():
    events = make_failures(count=3)

    events += make_failures(
        count=3,
        source_host="another-endpoint",
    )

    assert detect_sudo_authentication_failures(events) == []


def test_separates_different_usernames():
    events = make_failures(count=3)

    events += make_failures(
        count=3,
        username="bob",
    )

    assert detect_sudo_authentication_failures(events) == []


@pytest.mark.parametrize(
    ("source_type", "category", "action"),
    [
        ("windows", "privilege", "sudo_authentication_failed"),
        ("linux", "authentication", "sudo_authentication_failed"),
        ("linux", "privilege", "sudo_command"),
        ("linux", "privilege", "sudo_session_opened"),
        ("linux", "privilege", "sudo_access_denied"),
    ],
)
def test_ignores_unrelated_events(source_type, category, action):
    events = make_failures(
        count=5,
        source_type=source_type,
        category=category,
        action=action,
    )

    assert detect_sudo_authentication_failures(events) == []


def test_preserves_event_evidence():
    events = make_failures()
    detections = detect_sudo_authentication_failures(events)

    assert detections[0].event_ids == [
        "sudo-failure-0",
        "sudo-failure-1",
        "sudo-failure-2",
        "sudo-failure-3",
        "sudo-failure-4",
    ]

    assert detections[0].first_seen == events[0].timestamp
    assert detections[0].last_seen == events[-1].timestamp


def test_generates_at_most_one_detection_per_host_and_user():
    events = make_failures(count=8)

    assert len(
        detect_sudo_authentication_failures(events)
    ) == 1


def test_invalid_threshold_is_rejected():
    with pytest.raises(ValueError):
        detect_sudo_authentication_failures(
            make_failures(),
            threshold=1,
        )


def test_invalid_window_is_rejected():
    with pytest.raises(ValueError):
        detect_sudo_authentication_failures(
            make_failures(),
            window_seconds=0,
        )


def test_detection_has_unique_id():
    detections = detect_sudo_authentication_failures(
        make_failures()
    )

    assert isinstance(detections[0], Detection)
    assert detections[0].detection_id
