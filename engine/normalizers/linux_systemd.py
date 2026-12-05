import hashlib
from datetime import datetime, timezone
from typing import Any

from engine.models.event import EventSeverity, SecurityEvent


SYSTEMD_MESSAGES = {
    "7d4958e842da4a758f6c1cdc7b36dcc5": "service_starting",
    "39f53479d3a045ac8e11786248231fbf": "service_started",
    "de5b426a63be47a7b6ac3eaac82e2f6f": "service_stopping",
    "9d1aaa27d60140bd96365438aad20286": "service_stopped",
}


LOGIND_POWER_MESSAGE_IDS = {
    "9e7066279dc8403da79ce4b1a69064b2",
    "98268866d1d54a499c4e98921d93bc40",
}

HOST_POWER_ACTIONS = {
    "host_reboot_scheduled",
    "host_rebooting",
    "host_poweroff_scheduled",
    "host_powering_off",
}


def _logind_power_action(
    entry: dict[str, Any],
    message_id: str | None,
    message: Any,
) -> str | None:
    """Identify host power events emitted by systemd-logind."""

    if message_id not in LOGIND_POWER_MESSAGE_IDS:
        return None

    if not (
        entry.get("_COMM") == "systemd-logind"
        or entry.get("_SYSTEMD_UNIT") == "systemd-logind.service"
    ):
        return None

    if not isinstance(message, str):
        return None

    normalized = message.casefold()

    if message_id == "9e7066279dc8403da79ce4b1a69064b2":
        if "reboot" in normalized:
            if " at " in normalized:
                return "host_reboot_scheduled"
            if "now" in normalized:
                return "host_rebooting"

        if "power off" in normalized:
            if " at " in normalized:
                return "host_poweroff_scheduled"
            if "now" in normalized:
                return "host_powering_off"

    if message_id == "98268866d1d54a499c4e98921d93bc40":
        if "system is rebooting" in normalized:
            return "host_rebooting"
        if "system is powering down" in normalized:
            return "host_powering_off"

    return None


def _severity_from_priority(priority: Any) -> EventSeverity:
    try:
        value = int(priority)
    except (TypeError, ValueError):
        return EventSeverity.INFO

    if value <= 2:
        return EventSeverity.CRITICAL
    if value == 3:
        return EventSeverity.HIGH
    if value == 4:
        return EventSeverity.MEDIUM
    if value == 5:
        return EventSeverity.LOW

    return EventSeverity.INFO


def parse_linux_systemd_entry(
    entry: dict[str, Any],
) -> SecurityEvent | None:
    """Normalize relevant structured systemd journal entries."""

    if not isinstance(entry, dict):
        return None

    cursor = entry.get("__CURSOR")
    timestamp_value = entry.get("__REALTIME_TIMESTAMP")
    hostname = entry.get("_HOSTNAME")
    message = entry.get("MESSAGE", "")
    unit = entry.get("UNIT")
    message_id = entry.get("MESSAGE_ID")
    job_type = entry.get("JOB_TYPE")
    job_result = entry.get("JOB_RESULT")
    priority = entry.get("PRIORITY")

    if not all(isinstance(value, str) and value for value in (
        cursor,
        timestamp_value,
        hostname,
    )):
        return None

    try:
        timestamp = datetime.fromtimestamp(
            int(timestamp_value) / 1_000_000,
            tz=timezone.utc,
        )
    except (ValueError, TypeError, OverflowError, OSError):
        return None

    action = _logind_power_action(entry, message_id, message)

    if action is None:
        action = SYSTEMD_MESSAGES.get(message_id)

    if (
        action not in HOST_POWER_ACTIONS
        and job_result
        and job_result != "done"
        and unit
    ):
        action = "service_failed"

    if action is None:
        return None

    severity = (
        EventSeverity.INFO
        if action in HOST_POWER_ACTIONS
        else _severity_from_priority(priority)
    )

    if action == "service_failed":
        severity = max(
            (severity, EventSeverity.HIGH),
            key=lambda item: [
                EventSeverity.INFO,
                EventSeverity.LOW,
                EventSeverity.MEDIUM,
                EventSeverity.HIGH,
                EventSeverity.CRITICAL,
            ].index(item),
        )

    event_hash = hashlib.sha256(cursor.encode("utf-8")).hexdigest()

    return SecurityEvent(
        event_id=f"linux-systemd-{event_hash}",
        timestamp=timestamp,
        source_host=hostname,
        source_type="linux",
        event_category="system",
        event_action=action,
        process_name=(
            "systemd-logind"
            if action in HOST_POWER_ACTIONS
            else "systemd"
        ),
        severity=severity,
        raw_event_reference=cursor,
        attributes={
            "unit": unit,
            "job_type": job_type,
            "job_result": job_result,
            "message_id": message_id,
            "priority": priority,
            "boot_id": entry.get("_BOOT_ID"),
            "comm": entry.get("_COMM"),
            "systemd_unit": entry.get("_SYSTEMD_UNIT"),
            "message": message,
            "journal_cursor": cursor,
        },
    )
