from datetime import datetime, timedelta, timezone

import pytest

from engine.correlation.engine import correlate_detections
from engine.models.detection import Detection
from engine.models.event import EventSeverity


BASE_TIME = datetime(
    2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc
)


def make_detection(
    rule_id: str,
    minutes_after: int,
    source_ip: str = "192.168.1.100",
    username: str = "admin",
    severity: EventSeverity = EventSeverity.HIGH,
    event_id: str = "event-1",
) -> Detection:
    timestamp = BASE_TIME + timedelta(minutes=minutes_after)

    return Detection(
        rule_id=rule_id,
        title=f"Test detection {rule_id}",
        description="Synthetic test detection",
        severity=severity,
        source_ip=source_ip,
        username=username,
        first_seen=timestamp,
        last_seen=timestamp,
        event_count=1,
        event_ids=[event_id],
    )


def test_correlates_different_rules_for_same_account():
    detections = [
        make_detection("PHY-AUTH-001", 0, event_id="event-1"),
        make_detection("PHY-PROC-001", 5, event_id="event-2"),
    ]

    incidents = correlate_detections(detections)

    assert len(incidents) == 1
    assert set(incidents[0].rule_ids) == {
        "PHY-AUTH-001",
        "PHY-PROC-001",
    }
    assert set(incidents[0].event_ids) == {
        "event-1",
        "event-2",
    }


def test_does_not_correlate_repeated_same_rule():
    detections = [
        make_detection("PHY-AUTH-001", 0),
        make_detection("PHY-AUTH-001", 2, event_id="event-2"),
    ]

    assert correlate_detections(detections) == []


def test_does_not_correlate_different_accounts():
    detections = [
        make_detection("PHY-AUTH-001", 0),
        make_detection(
            "PHY-PROC-001",
            2,
            username="another_user",
            event_id="event-2",
        ),
    ]

    assert correlate_detections(detections) == []


def test_does_not_correlate_events_outside_window():
    detections = [
        make_detection("PHY-AUTH-001", 0),
        make_detection("PHY-PROC-001", 15, event_id="event-2"),
    ]

    assert correlate_detections(
        detections,
        window_seconds=600,
    ) == []


def test_incident_uses_highest_detection_severity():
    detections = [
        make_detection(
            "PHY-AUTH-001",
            0,
            severity=EventSeverity.MEDIUM,
        ),
        make_detection(
            "PHY-PROC-001",
            2,
            severity=EventSeverity.CRITICAL,
            event_id="event-2",
        ),
    ]

    incidents = correlate_detections(detections)

    assert incidents[0].severity == EventSeverity.CRITICAL


def test_invalid_correlation_window_is_rejected():
    with pytest.raises(ValueError):
        correlate_detections([], window_seconds=0)


def test_correlates_detections_from_same_host():
    detections = [
        make_detection(
            "PHY-PROC-001",
            0,
            source_ip=None,
            username=None,
            event_id="process-event",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-NET-001",
            5,
            source_ip=None,
            username=None,
            event_id="network-event",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),
    ]

    incidents = correlate_detections(detections)

    assert len(incidents) == 1
    assert incidents[0].source_host == "WORKSTATION-01"
    assert incidents[0].correlation_basis == "source_host"
    assert set(incidents[0].rule_ids) == {
        "PHY-PROC-001",
        "PHY-NET-001",
    }


def test_does_not_correlate_different_hosts():
    detections = [
        make_detection(
            "PHY-PROC-001", 0
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-NET-001", 2, event_id="event-2"
        ).model_copy(update={"source_host": "WORKSTATION-02"}),
    ]

    assert correlate_detections(detections) == []


def test_host_correlation_rejects_conflicting_usernames():
    detections = [
        make_detection(
            "PHY-PROC-001", 0, username="alice"
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-NET-001", 2, username="bob", event_id="event-2"
        ).model_copy(update={"source_host": "WORKSTATION-01"}),
    ]

    assert correlate_detections(detections) == []


def test_host_correlation_rejects_conflicting_source_ips():
    detections = [
        make_detection(
            "PHY-PROC-001", 0, source_ip="192.168.1.10"
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-NET-001",
            2,
            source_ip="192.168.1.20",
            event_id="event-2",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),
    ]

    assert correlate_detections(detections) == []
