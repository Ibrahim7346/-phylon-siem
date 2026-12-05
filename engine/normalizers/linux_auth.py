import hashlib
import re
from datetime import datetime, tzinfo

from engine.models.event import EventSeverity, SecurityEvent


ISO_SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T"
    r"\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<process>[A-Za-z0-9_.-]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<process>[A-Za-z0-9_.-]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

SSH_AUTH_PATTERN = re.compile(
    r"^(?P<result>Failed|Accepted)\s+"
    r"(?P<method>\S+)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?"
    r"(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
)

INVALID_USER_PATTERN = re.compile(
    r"^Invalid user\s+(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
)


def parse_linux_auth_line(
    line: str,
    *,
    year: int,
    log_timezone: tzinfo,
) -> SecurityEvent | None:
    """
    Normalize a traditional Linux SSH authentication log entry.

    Returns None for unsupported or malformed entries.

    The caller must supply the year and timezone because traditional
    syslog timestamps do not contain either value.
    """

    if not isinstance(line, str) or not line.strip():
        return None

    if log_timezone is None:
        raise ValueError("log_timezone must be provided")

    raw_line = line.strip()

    match = ISO_SYSLOG_PATTERN.match(raw_line)
    timestamp = None

    if match:
        try:
            timestamp_text = match.group("timestamp")
            timestamp = datetime.fromisoformat(
                timestamp_text.replace("Z", "+00:00")
            )
        except ValueError:
            return None
    else:
        match = SYSLOG_PATTERN.match(raw_line)

        if not match:
            return None

        try:
            timestamp = datetime.strptime(
                f"{year} {match.group('timestamp')}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=log_timezone)
        except ValueError:
            return None

    process = match.group("process")

    if process != "sshd":
        return None

    message = match.group("message")
    auth_match = SSH_AUTH_PATTERN.match(message)

    if auth_match:
        result = auth_match.group("result")
        method = auth_match.group("method")
        username = auth_match.group("username")
        source_ip = auth_match.group("ip")
        port = auth_match.group("port")

        action = (
            "login_failed" if result == "Failed" else "login_success"
        )
        severity = (
            EventSeverity.MEDIUM
            if result == "Failed"
            else EventSeverity.INFO
        )

    else:
        invalid_match = INVALID_USER_PATTERN.match(message)

        if not invalid_match:
            return None

        username = invalid_match.group("username")
        source_ip = invalid_match.group("ip")
        port = invalid_match.group("port")
        method = None
        action = "invalid_user"
        severity = EventSeverity.LOW

    try:
        event_data = {
            "event_id": "linux-auth-" + hashlib.sha256(
                f"{year}|{line.strip()}".encode("utf-8")
            ).hexdigest(),
            "timestamp": timestamp,
            "source_host": match.group("host"),
            "source_type": "linux",
            "event_category": "authentication",
            "event_action": action,
            "source_ip": source_ip,
            "source_port": int(port) if port else None,
            "username": username,
            "process_name": process,
            "severity": severity,
            "attributes": {
                "authentication_method": method,
                "process_id": match.group("pid"),
                "raw_log": line.strip(),
            },
        }

        return SecurityEvent(**event_data)

    except (ValueError, TypeError):
        return None
