from collections import defaultdict

from engine.models.detection import Detection
from engine.models.event import EventSeverity, SecurityEvent


RULE_ID = "PHY-WIN-LOG-001"
RULE_NAME = "Windows Event Log Cleared"

LOG_CLEAR_ACTIONS = {
    "security_log_cleared",
    "event_log_cleared",
}


def detect_windows_log_clearing(
    events: list[SecurityEvent],
) -> list[Detection]:
    """
    Detect Windows Security or System event log clearing.

    Evidence is grouped by source host and event action.
    One detection is generated per host/action pair per batch.
    """

    grouped_events = defaultdict(list)

    for event in events:
        if (
            event.source_type != "windows"
            or event.event_category != "security"
            or event.event_action not in LOG_CLEAR_ACTIONS
        ):
            continue

        grouped_events[
            (event.source_host, event.event_action)
        ].append(event)

    detections = []

    for (source_host, action), group in grouped_events.items():
        ordered = sorted(group, key=lambda event: event.timestamp)

        usernames = {
            event.username
            for event in ordered
            if event.username
        }

        windows_event_ids = sorted({
            event.attributes["windows_event_id"]
            for event in ordered
            if isinstance(event.attributes.get("windows_event_id"), int)
        })

        detections.append(
            Detection(
                rule_id=RULE_ID,
                title=RULE_NAME,
                description=(
                    f"Windows event log clearing activity detected "
                    f"on {source_host}. "
                    f"Action: {action}. "
                    f"{len(ordered)} event(s) recorded."
                ),
                severity=EventSeverity.HIGH,
                source_host=source_host,
                username=(
                    next(iter(usernames))
                    if len(usernames) == 1
                    else None
                ),
                event_category="security",
                event_action=action,
                first_seen=ordered[0].timestamp,
                last_seen=ordered[-1].timestamp,
                event_count=len(ordered),
                event_ids=[
                    event.event_id for event in ordered
                ],
                attributes={
                    "windows_event_ids": windows_event_ids,
                    "channels": sorted({
                        str(event.attributes.get("channel"))
                        for event in ordered
                        if event.attributes.get("channel")
                    }),
                    "providers": sorted({
                        str(event.attributes.get("provider"))
                        for event in ordered
                        if event.attributes.get("provider")
                    }),
                },
            )
        )

    return detections
