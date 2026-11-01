from collections import defaultdict
from datetime import timedelta

from engine.models.detection import Detection
from engine.models.event import EventSeverity
from engine.models.incident import Incident


SEVERITY_RANK = {
    EventSeverity.INFO: 0,
    EventSeverity.LOW: 1,
    EventSeverity.MEDIUM: 2,
    EventSeverity.HIGH: 3,
    EventSeverity.CRITICAL: 4,
}


def correlate_detections(
    detections: list[Detection],
    window_seconds: int = 600,
) -> list[Incident]:
    """
    Group related detections into incidents.

    Detections must share a source IP and username.
    At least two distinct detection rules must occur
    within the configured time window.
    """

    if window_seconds <= 0:
        raise ValueError("Correlation window must be positive")

    grouped = defaultdict(list)

    for detection in detections:
        key = (detection.source_ip, detection.username)
        grouped[key].append(detection)

    incidents = []

    for (source_ip, username), group in grouped.items():
        ordered = sorted(
            group,
            key=lambda detection: detection.first_seen,
        )

        for right, current in enumerate(ordered):
            window_start = current.last_seen - timedelta(
                seconds=window_seconds
            )

            window = [
                detection
                for detection in ordered[:right + 1]
                if detection.first_seen >= window_start
            ]

            distinct_rules = {
                detection.rule_id for detection in window
            }

            if len(distinct_rules) < 2:
                continue

            event_ids = list(dict.fromkeys(
                event_id
                for detection in window
                for event_id in detection.event_ids
            ))

            rule_ids = sorted(distinct_rules)

            highest_severity = max(
                (detection.severity for detection in window),
                key=lambda severity: SEVERITY_RANK[severity],
            )

            incidents.append(
                Incident(
                    title="Multiple Suspicious Activities",
                    description=(
                        f"{len(rule_ids)} different detection rules "
                        f"identified suspicious activity involving "
                        f"account {username} from {source_ip} "
                        f"within {window_seconds} seconds."
                    ),
                    severity=highest_severity,
                    source_ip=source_ip,
                    username=username,
                    first_seen=min(
                        detection.first_seen for detection in window
                    ),
                    last_seen=max(
                        detection.last_seen for detection in window
                    ),
                    detection_ids=[
                        detection.detection_id
                        for detection in window
                    ],
                    rule_ids=rule_ids,
                    event_ids=event_ids,
                )
            )

            # One incident per IP/account pair per input batch.
            break

    return incidents
