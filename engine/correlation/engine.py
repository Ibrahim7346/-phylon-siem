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
    Correlate detections using a shared host or account identity.

    Host-based groups require the same hostname and reject
    candidate groups containing conflicting known IPs or usernames.

    Account-based groups require the same source IP and username.
    At least two distinct rules must occur within the time window.
    """

    if window_seconds <= 0:
        raise ValueError("Correlation window must be positive")

    grouped = defaultdict(list)

    for detection in detections:
        if detection.source_host:
            key = ("host", detection.source_host)
        elif detection.source_ip and detection.username:
            key = ("account", detection.source_ip, detection.username)
        else:
            # Insufficient shared identity: do not correlate.
            continue

        grouped[key].append(detection)

    incidents = []

    for key, group in grouped.items():
        ordered = sorted(
            group,
            key=lambda detection: detection.first_seen,
        )

        for right, current in enumerate(ordered):
            window_start = current.last_seen - timedelta(
                seconds=window_seconds
            )

            candidates = [
                detection
                for detection in ordered[:right + 1]
                if detection.first_seen >= window_start
                and detection.last_seen <= current.last_seen
            ]

            # Reject host-based candidate groups with conflicting
            # known account or IP identities.
            if key[0] == "host":
                usernames = {
                    detection.username
                    for detection in candidates
                    if detection.username is not None
                }
                source_ips = {
                    detection.source_ip
                    for detection in candidates
                    if detection.source_ip is not None
                }

                if len(usernames) > 1 or len(source_ips) > 1:
                    continue

            distinct_rules = {
                detection.rule_id for detection in candidates
            }

            if len(distinct_rules) < 2:
                continue

            event_ids = list(dict.fromkeys(
                event_id
                for detection in candidates
                for event_id in detection.event_ids
            ))

            rule_ids = sorted(distinct_rules)

            highest_severity = max(
                (detection.severity for detection in candidates),
                key=lambda severity: SEVERITY_RANK[severity],
            )

            source_host = (
                current.source_host if key[0] == "host" else None
            )

            source_ip = next(
                (
                    detection.source_ip
                    for detection in candidates
                    if detection.source_ip is not None
                ),
                None,
            )

            username = next(
                (
                    detection.username
                    for detection in candidates
                    if detection.username is not None
                ),
                None,
            )

            if key[0] == "host":
                description = (
                    f"{len(rule_ids)} different detection rules "
                    f"identified suspicious activity on host "
                    f"{source_host} within {window_seconds} seconds."
                )
                correlation_basis = "source_host"
            else:
                description = (
                    f"{len(rule_ids)} different detection rules "
                    f"identified suspicious activity involving "
                    f"account {username} from {source_ip} "
                    f"within {window_seconds} seconds."
                )
                correlation_basis = "source_ip_and_username"

            incidents.append(
                Incident(
                    title="Multiple Suspicious Activities",
                    description=description,
                    severity=highest_severity,
                    source_host=source_host,
                    source_ip=source_ip,
                    username=username,
                    correlation_basis=correlation_basis,
                    first_seen=min(
                        detection.first_seen for detection in candidates
                    ),
                    last_seen=max(
                        detection.last_seen for detection in candidates
                    ),
                    detection_ids=[
                        detection.detection_id
                        for detection in candidates
                    ],
                    rule_ids=rule_ids,
                    event_ids=event_ids,
                )
            )

            # One incident per correlation group per input batch.
            break

    return incidents
