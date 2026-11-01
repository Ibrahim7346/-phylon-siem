from collections import defaultdict
from datetime import timedelta

from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent


RULE_ID = "PHY-AUTH-001"
RULE_NAME = "Repeated Failed Authentication"


def detect_brute_force(
    events: list[SecurityEvent],
    threshold: int = 5,
    window_seconds: int = 300,
) -> list[Detection]:
    """
    Detect repeated failed authentication attempts.

    Events are grouped by source IP and username.
    A detection is generated when the threshold is reached
    inside the configured time window.

    This initial implementation generates at most one detection
    per source-IP/username pair per input batch.
    """

    if threshold < 2:
        raise ValueError("Threshold must be at least 2")

    if window_seconds <= 0:
        raise ValueError("Window must be greater than zero")

    grouped_events = defaultdict(list)

    for event in events:
        if (
            event.event_category != "authentication"
            or event.event_action != "login_failed"
        ):
            continue

        # Both fields are needed for reliable grouping.
        if event.source_ip is None or not event.username:
            continue

        key = (str(event.source_ip), event.username)
        grouped_events[key].append(event)

    detections = []

    for (source_ip, username), group in grouped_events.items():
        ordered = sorted(group, key=lambda event: event.timestamp)

        left = 0

        for right, current_event in enumerate(ordered):
            cutoff = current_event.timestamp - timedelta(
                seconds=window_seconds
            )

            while ordered[left].timestamp < cutoff:
                left += 1

            window_events = ordered[left:right + 1]

            if len(window_events) >= threshold:
                evidence = window_events[-threshold:]

                detections.append(
                    Detection(
                        rule_id=RULE_ID,
                        title=RULE_NAME,
                        description=(
                            f"{len(evidence)} failed authentication "
                            f"attempts from {source_ip} against "
                            f"account {username} within "
                            f"{window_seconds} seconds."
                        ),
                        severity=EventSeverity.HIGH,
                        source_ip=source_ip,
                        username=username,
                        first_seen=evidence[0].timestamp,
                        last_seen=evidence[-1].timestamp,
                        event_count=len(evidence),
                        event_ids=[
                            event.event_id for event in evidence
                        ],
                    )
                )

                # One detection per pair for this input batch.
                break

    return detections
