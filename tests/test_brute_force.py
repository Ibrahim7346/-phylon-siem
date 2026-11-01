from datetime import datetime, timedelta, timezone

import pytest

from engine.detectors.brute_force import detect_brute_force
from engine.models.detection import Detection
from engine.models.event import SecurityEvent, EventSeverity


def make_event(
    event_id,
    timestamp,
    source_ip="192.168.1.100",
    username="admin",
    action="login_failed",
    category="authentication",
):
    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_host="ubuntu-endpoint",
        source_type="linux",
        event_category=category,
        event_action=action,
        source_ip=source_ip,
        username=username,
        severity=EventSeverity.MEDIUM,
    )


def make_failed_attempts(count=5, interval=30):
    start = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)

    return [
        make_event(
            event_id=f"event-{i}",
            timestamp=start + timedelta(seconds=i * interval),
        )
        for i in range(count)
    ]


def test_detects_brute_force():
    detections = detect_brute_force(make_failed_attempts())

    assert len(detections) == 1

    detection = detections[0]

    assert detection.rule_id == "PHY-AUTH-001"
    assert detection.severity == EventSeverity.HIGH
    assert detection.source_ip == "192.168.1.100"
    assert detection.username == "admin"
    assert detection.event_count == 5


def test_does_not_detect_below_threshold():
    events = make_failed_attempts(count=4)

    assert detect_brute_force(events) == []


def test_does_not_detect_attempts_outside_window():
    events = make_failed_attempts(
        count=5,
        interval=100,
    )

    assert detect_brute_force(
        events,
        threshold=5,
        window_seconds=300,
    ) == []


def test_ignores_successful_logins():
    events = [
        make_event(
            event_id=f"success-{i}",
            timestamp=datetime(
                2026, 11, 1, 10, 0, tzinfo=timezone.utc
            ) + timedelta(seconds=i * 10),
            action="login_success",
        )
        for i in range(10)
    ]

    assert detect_brute_force(events) == []


def test_separates_different_source_ips():
    events = make_failed_attempts(count=3)

    events += [
        make_event(
            event_id=f"other-{i}",
            timestamp=datetime(
                2026, 11, 1, 10, 0, tzinfo=timezone.utc
            ) + timedelta(seconds=i * 10),
            source_ip="192.168.1.200",
        )
        for i in range(3)
    ]

    assert detect_brute_force(events) == []


def test_detection_preserves_event_evidence():
    events = make_failed_attempts()
    detections = detect_brute_force(events)

    assert detections[0].event_ids == [
        "event-0",
        "event-1",
        "event-2",
        "event-3",
        "event-4",
    ]


def test_invalid_threshold_is_rejected():
    with pytest.raises(ValueError):
        detect_brute_force(make_failed_attempts(), threshold=1)


def test_invalid_window_is_rejected():
    with pytest.raises(ValueError):
        detect_brute_force(make_failed_attempts(), window_seconds=0)


def test_detection_has_unique_id():
    detections = detect_brute_force(make_failed_attempts())

    assert isinstance(detections[0], Detection)
    assert detections[0].detection_id
