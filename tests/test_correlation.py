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


def test_matches_existing_host_incident():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection(
        "PHY-NET-001", 5
    ).model_copy(update={"source_host": "WORKSTATION-01"})

    assert detection_matches_incident(
        detection,
        correlation_basis="source_host",
        source_host="WORKSTATION-01",
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
    )


def test_host_incident_rejects_conflicting_username():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection(
        "PHY-NET-001", 5, username="another_user"
    ).model_copy(update={"source_host": "WORKSTATION-01"})

    assert not detection_matches_incident(
        detection,
        correlation_basis="source_host",
        source_host="WORKSTATION-01",
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
    )


def test_account_incident_requires_exact_account_identity():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection(
        "PHY-NET-001", 5
    )

    assert detection_matches_incident(
        detection,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
    )

    conflicting = detection.model_copy(
        update={"username": "another_user"}
    )

    assert not detection_matches_incident(
        conflicting,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
    )


def test_account_incident_rejects_detection_with_host_identity():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection(
        "PHY-NET-001", 5
    ).model_copy(update={"source_host": "WORKSTATION-01"})

    assert not detection_matches_incident(
        detection,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
    )


def test_matching_accepts_detection_at_window_boundary():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection("PHY-NET-001", 10)

    assert detection_matches_incident(
        detection,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
        window_seconds=600,
    )


def test_matching_accepts_out_of_order_detection_within_window():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection("PHY-NET-001", -5)

    assert detection_matches_incident(
        detection,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
        window_seconds=600,
    )


def test_matching_rejects_detection_outside_window():
    from engine.correlation.engine import detection_matches_incident

    detection = make_detection("PHY-NET-001", 11)

    assert not detection_matches_incident(
        detection,
        correlation_basis="source_ip_and_username",
        source_host=None,
        source_ip="192.168.1.100",
        username="admin",
        first_seen=BASE_TIME,
        last_seen=BASE_TIME,
        window_seconds=600,
    )


def test_correlates_separate_activity_clusters_for_same_account():
    detections = [
        make_detection("PHY-AUTH-001", 0, event_id="cluster-one-auth"),
        make_detection("PHY-PROC-001", 5, event_id="cluster-one-process"),
        make_detection("PHY-AUTH-002", 30, event_id="cluster-two-auth"),
        make_detection("PHY-NET-001", 35, event_id="cluster-two-network"),
    ]

    incidents = correlate_detections(detections, window_seconds=600)

    assert len(incidents) == 2
    assert {
        frozenset(incident.event_ids)
        for incident in incidents
    } == {
        frozenset({"cluster-one-auth", "cluster-one-process"}),
        frozenset({"cluster-two-auth", "cluster-two-network"}),
    }


def test_host_windows_with_conflicting_identities_are_not_merged():
    detections = [
        make_detection(
            "PHY-AUTH-001",
            0,
            username="alice",
            event_id="alice-event",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-PROC-001",
            10,
            source_ip=None,
            username=None,
            event_id="unknown-identity-event",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),

        make_detection(
            "PHY-NET-001",
            20,
            username="bob",
            event_id="bob-event",
        ).model_copy(update={"source_host": "WORKSTATION-01"}),
    ]

    incidents = correlate_detections(
        detections,
        window_seconds=600,
    )

    assert len(incidents) == 2
    assert {incident.username for incident in incidents} == {
        "alice",
        "bob",
    }
    assert {
        frozenset(incident.event_ids)
        for incident in incidents
    } == {
        frozenset({"alice-event", "unknown-identity-event"}),
        frozenset({"unknown-identity-event", "bob-event"}),
    }
