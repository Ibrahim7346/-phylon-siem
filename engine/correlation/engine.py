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

        qualifying_groups = []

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

            qualifying_groups.append({
                detection.detection_id: detection
                for detection in candidates
            })

        # Merge qualifying windows that share evidence, but never
        # combine host groups with conflicting known identities.
        merged_groups = []

        for candidate_group in qualifying_groups:
            merged = dict(candidate_group)
            changed = True

            while changed:
                changed = False

                for existing in merged_groups[:]:
                    if not (merged.keys() & existing.keys()):
                        continue

                    combined = {**merged, **existing}

                    if key[0] == "host":
                        usernames = {
                            detection.username
                            for detection in combined.values()
                            if detection.username is not None
                        }
                        source_ips = {
                            detection.source_ip
                            for detection in combined.values()
                            if detection.source_ip is not None
                        }

                        if len(usernames) > 1 or len(source_ips) > 1:
                            continue

                    merged = combined
                    merged_groups.remove(existing)
                    changed = True

            merged_groups.append(merged)

        for merged_group in merged_groups:
            candidates = sorted(
                merged_group.values(),
                key=lambda detection: (
                    detection.first_seen,
                    detection.detection_id,
                ),
            )

            rule_ids = sorted({
                detection.rule_id for detection in candidates
            })

            event_ids = list(dict.fromkeys(
                event_id
                for detection in candidates
                for event_id in detection.event_ids
            ))

            highest_severity = max(
                (detection.severity for detection in candidates),
                key=lambda severity: SEVERITY_RANK[severity],
            )

            source_host = (
                key[1] if key[0] == "host" else None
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

    return incidents


def detection_matches_incident(
    detection: Detection,
    *,
    correlation_basis: str,
    source_host: str | None,
    source_ip: str | None,
    username: str | None,
    first_seen,
    last_seen,
    window_seconds: int = 600,
) -> bool:
    """
    Determine whether a detection belongs to an existing incident.

    Matching requires the same correlation identity and a timestamp
    interval within the configured distance of existing incident evidence.
    """

    if window_seconds <= 0:
        raise ValueError("Correlation window must be positive")

    if detection.last_seen < detection.first_seen:
        return False

    if last_seen < first_seen:
        return False

    if correlation_basis == "source_host":
        if not source_host or detection.source_host != source_host:
            return False

        if (
            source_ip is not None
            and detection.source_ip is not None
            and detection.source_ip != source_ip
        ):
            return False

        if (
            username is not None
            and detection.username is not None
            and detection.username != username
        ):
            return False

    elif correlation_basis == "source_ip_and_username":
        if detection.source_host is not None:
            return False

        if (
            not source_ip
            or not username
            or detection.source_ip != source_ip
            or detection.username != username
        ):
            return False

    else:
        return False

    window = timedelta(seconds=window_seconds)

    if detection.first_seen > last_seen:
        time_gap = detection.first_seen - last_seen
    elif detection.last_seen < first_seen:
        time_gap = first_seen - detection.last_seen
    else:
        time_gap = timedelta(0)

    return time_gap <= window
