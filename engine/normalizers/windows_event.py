import hashlib
import ipaddress
import json
from datetime import datetime
from typing import Any

from engine.models.event import EventSeverity, SecurityEvent


SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing"
SCM_PROVIDER = "Service Control Manager"
USER32_PROVIDER = "User32"
EVENTLOG_PROVIDER = "EventLog"
WINDOWS_EVENTLOG_PROVIDER = "Microsoft-Windows-Eventlog"

SECURITY_ACTIONS = {
    4624: ("authentication", "login_success", EventSeverity.INFO),
    4625: ("authentication", "login_failed", EventSeverity.MEDIUM),
    4634: ("authentication", "logoff", EventSeverity.INFO),
    4647: ("authentication", "user_initiated_logoff", EventSeverity.INFO),
    4648: ("authentication", "explicit_credentials_used", EventSeverity.MEDIUM),
    4672: ("privilege", "special_privileges_assigned", EventSeverity.LOW),
    4688: ("process", "process_created", EventSeverity.INFO),
    4738: ("account", "user_account_changed", EventSeverity.MEDIUM),
    4798: ("discovery", "user_local_group_enumeration", EventSeverity.LOW),
    4799: ("discovery", "local_group_enumeration", EventSeverity.LOW),
}

SYSTEM_ACTIONS = {
    (SCM_PROVIDER, 7000): ("service", "service_start_failed", EventSeverity.MEDIUM),
    (SCM_PROVIDER, 7034): ("service", "service_terminated_unexpectedly", EventSeverity.MEDIUM),
    (SCM_PROVIDER, 7040): ("service", "service_start_type_changed", EventSeverity.MEDIUM),
    (SCM_PROVIDER, 7045): ("service", "service_installed", EventSeverity.MEDIUM),
    (USER32_PROVIDER, 1074): ("system", "shutdown_or_restart_initiated", EventSeverity.INFO),
    (WINDOWS_EVENTLOG_PROVIDER, 104): ("security", "event_log_cleared", EventSeverity.HIGH),
    (EVENTLOG_PROVIDER, 6005): ("system", "event_log_started", EventSeverity.INFO),
    (EVENTLOG_PROVIDER, 6006): ("system", "event_log_stopped", EventSeverity.INFO),
}


def _optional_ip(value: Any) -> str | None:
    if not isinstance(value, str) or value.strip() in {"", "-", "::", "0.0.0.0"}:
        return None

    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _optional_port(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None

    return port if 1 <= port <= 65535 else None


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("time_created_utc must be a non-empty ISO-8601 string")

    parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("time_created_utc must include a timezone")

    return parsed


def parse_windows_event(record: dict[str, Any] | None) -> SecurityEvent | None:
    """Normalize a supported Windows Event Log JSONL record."""

    if not isinstance(record, dict):
        raise ValueError("Windows event record must be a JSON object")

    required = (
        "computer",
        "channel",
        "provider",
        "event_id",
        "record_id",
        "time_created_utc",
    )
    missing = [key for key in required if record.get(key) is None]

    if missing:
        raise ValueError(f"Windows event record is missing fields: {', '.join(missing)}")

    computer = str(record["computer"]).strip()
    channel = str(record["channel"]).strip()
    provider = str(record["provider"]).strip()

    if not computer or not channel or not provider:
        raise ValueError("computer, channel and provider cannot be empty")

    try:
        event_id = int(record["event_id"])
        record_id = int(record["record_id"])
    except (TypeError, ValueError) as exc:
        raise ValueError("event_id and record_id must be integers") from exc

    if event_id < 0 or record_id < 0:
        raise ValueError("event_id and record_id cannot be negative")

    data = record.get("data", {})
    if not isinstance(data, dict):
        raise ValueError("data must be a JSON object")

    if channel == "Security" and provider == SECURITY_PROVIDER:
        mapping = SECURITY_ACTIONS.get(event_id)
    elif (
        channel == "Security"
        and provider == WINDOWS_EVENTLOG_PROVIDER
        and event_id == 1102
    ):
        mapping = ("security", "security_log_cleared", EventSeverity.HIGH)
    elif channel == "System":
        mapping = SYSTEM_ACTIONS.get((provider, event_id))
    else:
        mapping = None

    # Valid but unsupported Windows events are intentionally ignored.
    if mapping is None:
        return None

    category, action, severity = mapping
    timestamp = _timestamp(record["time_created_utc"])

    stable_identity = "|".join(
        (
            computer.casefold(),
            channel,
            provider,
            str(record_id),
            timestamp.isoformat(),
        )
    )
    stable_id = hashlib.sha256(stable_identity.encode("utf-8")).hexdigest()

    username = (
        data.get("TargetUserName")
        or data.get("SubjectUserName")
        or data.get("User")
    )
    if username in {"-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}:
        username = None

    source_ip = None
    source_port = None

    if event_id in {4624, 4625}:
        source_ip = _optional_ip(data.get("IpAddress"))
        source_port = _optional_port(data.get("IpPort"))

    process_name = (
        data.get("NewProcessName")
        or data.get("ProcessName")
        or data.get("ImagePath")
        or data.get("param1")
    )
    if not isinstance(process_name, str) or process_name in {"", "-"}:
        process_name = None

    attributes = {
        "channel": channel,
        "provider": provider,
        "windows_event_id": event_id,
        "record_id": record_id,
        "event_version": record.get("version"),
        "event_data": data,
        "message": record.get("message"),
    }

    if event_id == 1074:
        attributes["shutdown_details"] = {
            f"param{index}": data.get(f"param{index}")
            for index in range(1, 8)
            if data.get(f"param{index}") is not None
        }

    try:
        return SecurityEvent(
            event_id=f"windows-{stable_id}",
            timestamp=timestamp,
            source_host=computer,
            source_type="windows",
            event_category=category,
            event_action=action,
            source_ip=source_ip,
            source_port=source_port,
            username=str(username) if username else None,
            process_name=process_name,
            severity=severity,
            raw_event_reference=f"{channel}:{record_id}",
            attributes=attributes,
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Could not normalize Windows event {event_id}: {exc}") from exc


def parse_windows_event_json(line: str) -> SecurityEvent | None:
    """Decode and normalize one JSONL line."""

    if not isinstance(line, str) or not line.strip():
        return None

    try:
        record = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed Windows event JSON: {exc}") from exc

    return parse_windows_event(record)
