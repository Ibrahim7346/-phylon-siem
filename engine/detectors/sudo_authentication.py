from collections import defaultdict
from datetime import timedelta

from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent


RULE_ID = "PHY-LINUX-SUDO-001"
RULE_NAME = "Repeated Sudo Authentication Failures"


def detect_sudo_authentication_failures(
    events: list[SecurityEvent],
    threshold: int = 5,
    window_seconds: int = 300,
) -> list[Detection]:
    """
    Detect repeated failed sudo authentication attempts.

    Events are grouped by source host and username.
    A HIGH detection is generated when the threshold is
    reached inside the configured time window.

    This implementation generates at most one detection
    per host/username pair per input batch.
    """

    if threshold < 2:
        raise ValueError("Threshold must be at least 2")

    if window_seconds <= 0:
        raise ValueError("Window must be greater than zero")

    grouped_events = defaultdict(list)

    for event in events:
        if (
            event.source_type != "linux"
            or event.event_category != "privilege"
            or event.event_action != "sudo_authentication_failed"
        ):
            continue

        if not event.source_host or not event.username:
            continue

        key = (event.source_host, event.username)
        grouped_events[key].append(event)

    detections = []

    for (source_host, username), group in grouped_events.items():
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
                            f"{len(evidence)} failed sudo "
                            f"authentication attempts for account "
                            f"{username} on {source_host} within "
                            f"{window_seconds} seconds."
                        ),
                        severity=EventSeverity.HIGH,
                        source_host=source_host,
                        username=username,
                        process_name="sudo",
                        event_category="privilege",
                        event_action="sudo_authentication_failed",
                        first_seen=evidence[0].timestamp,
                        last_seen=evidence[-1].timestamp,
                        event_count=len(evidence),
                        event_ids=[
                            event.event_id for event in evidence
                        ],
                    )
                )

                break

    return detections
