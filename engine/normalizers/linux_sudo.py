import hashlib
import re
from datetime import datetime, tzinfo

from engine.models.event import EventSeverity, SecurityEvent


ISO_SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T"
    r"\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<process>sudo)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<process>sudo)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

COMMAND_PATTERN = re.compile(
    r"^(?P<username>\S+)\s*:\s*"
    r"TTY=(?P<terminal>.*?)\s*;\s*"
    r"PWD=(?P<working_directory>.*?)\s*;\s*"
    r"USER=(?P<target_user>\S+)\s*;\s*"
    r"COMMAND=(?P<command>.*)$"
)

SESSION_PATTERN = re.compile(
    r"^pam_unix\(sudo:session\): session "
    r"(?P<state>opened|closed) for user "
    r"(?P<target_user>[^\s(]+)"
    r"(?:\(uid=\d+\))? by "
    r"(?P<username>\S+)"
    r"\(uid=\d+\)"
)

AUTH_FAILURE_PATTERN = re.compile(
    r"^pam_unix\(sudo:auth\): authentication failure"
)

SUDOERS_DENIAL_PATTERN = re.compile(
    r"^(?P<username>\S+)\s*:\s*"
    r".*user NOT in sudoers"
)


def parse_linux_sudo_line(
    line: str,
    *,
    year: int,
    log_timezone: tzinfo,
) -> SecurityEvent | None:
    """Normalize supported Linux sudo events from syslog entries."""

    if not isinstance(line, str) or not line.strip():
        return None

    if log_timezone is None:
        raise ValueError("log_timezone must be provided")

    raw_line = line.strip()

    match = ISO_SYSLOG_PATTERN.match(raw_line)
    timestamp = None

    if match:
        try:
            timestamp = datetime.fromisoformat(
                match.group("timestamp").replace("Z", "+00:00")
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

    message = match.group("message")

    username = None
    target_user = None
    action = None
    severity = EventSeverity.INFO
    attributes = {}

    command_match = COMMAND_PATTERN.match(message)

    if command_match:
        username = command_match.group("username")
        target_user = command_match.group("target_user")
        action = "sudo_command"
        attributes = {
            "terminal": command_match.group("terminal"),
            "working_directory": command_match.group(
                "working_directory"
            ),
            "target_user": target_user,
            "command": command_match.group("command"),
        }

    else:
        session_match = SESSION_PATTERN.match(message)

        if session_match:
            username = session_match.group("username")
            target_user = session_match.group("target_user")
            state = session_match.group("state")

            action = (
                "sudo_session_opened"
                if state == "opened"
                else "sudo_session_closed"
            )
            attributes = {"target_user": target_user}

        else:
            denial_match = SUDOERS_DENIAL_PATTERN.match(message)

            if denial_match:
                username = denial_match.group("username")
                action = "sudo_access_denied"
                severity = EventSeverity.MEDIUM

            elif AUTH_FAILURE_PATTERN.match(message):
                logname_match = re.search(
                    r"(?:^|\s)logname=(\S+)",
                    message,
                )
                target_match = re.search(
                    r"(?:^|\s)user=(\S+)",
                    message,
                )

                username = (
                    logname_match.group(1)
                    if logname_match and logname_match.group(1) != "?"
                    else None
                )
                target_user = (
                    target_match.group(1) if target_match else None
                )
                action = "sudo_authentication_failed"
                severity = EventSeverity.MEDIUM
                attributes = {"target_user": target_user}

            else:
                return None

    try:
        event_id = hashlib.sha256(
            f"{year}|{raw_line}".encode("utf-8")
        ).hexdigest()

        return SecurityEvent(
            event_id=f"linux-sudo-{event_id}",
            timestamp=timestamp,
            source_host=match.group("host"),
            source_type="linux",
            event_category="privilege",
            event_action=action,
            username=username,
            process_name="sudo",
            severity=severity,
            attributes={
                **attributes,
                "process_id": match.group("pid"),
                "raw_log": raw_line,
            },
        )

    except (ValueError, TypeError):
        return None
