"""Normalize Wazuh JSON alerts into PHYLON security events."""

import hashlib
import json
from datetime import datetime
from typing import Any

from engine.models.event import EventSeverity, SecurityEvent


def _required_mapping(
    value: Any,
    field: str,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Wazuh alert field '{field}' must be an object")
    return value


def _required_text(
    value: Any,
    field: str,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Wazuh alert field '{field}' is required")
    return value.strip()


def _severity_from_rule_level(level: int) -> EventSeverity:
    """Conservative PHYLON severity mapping; preserve original level."""
    if level >= 12:
        return EventSeverity.CRITICAL
    if level >= 8:
        return EventSeverity.HIGH
    if level >= 5:
        return EventSeverity.MEDIUM
    if level >= 3:
        return EventSeverity.LOW
    return EventSeverity.INFO


def parse_wazuh_alert(
    record: dict[str, Any],
    *,
    manager_name: str | None = None,
) -> SecurityEvent:
    """Normalize one Wazuh alert record."""

    if not isinstance(record, dict):
        raise ValueError("Wazuh alert must be a JSON object")

    timestamp_text = _required_text(
        record.get("timestamp"),
        "timestamp",
    )

    try:
        timestamp = datetime.fromisoformat(
            timestamp_text.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError("Invalid Wazuh alert timestamp") from exc

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Wazuh alert timestamp must include timezone")

    rule = _required_mapping(record.get("rule"), "rule")
    agent = _required_mapping(record.get("agent"), "agent")

    rule_id = _required_text(rule.get("id"), "rule.id")
    agent_name = _required_text(agent.get("name"), "agent.name")

    level = rule.get("level")
    if isinstance(level, bool) or not isinstance(level, int):
        raise ValueError("Wazuh alert field 'rule.level' must be an integer")
    if not 0 <= level <= 15:
        raise ValueError("Wazuh alert rule.level must be between 0 and 15")

    alert_id = record.get("id")
    if alert_id is not None:
        if not isinstance(alert_id, (str, int)) or isinstance(alert_id, bool):
            raise ValueError("Wazuh alert field 'id' must be text or integer")
        alert_id = str(alert_id)

    manager = record.get("manager")
    if manager is not None:
        manager = _required_mapping(manager, "manager")
        manager_name = _required_text(
            manager.get("name"),
            "manager.name",
        )
    elif manager_name is not None:
        manager_name = _required_text(manager_name, "manager_name")

    description = _required_text(
        rule.get("description"),
        "rule.description",
    )

    if not manager_name:
        manager_name = "unknown-manager"

    identity = (
        f"{manager_name}|{alert_id}"
        if alert_id
        else hashlib.sha256(
            json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
    )

    event_digest = hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()

    event_id = f"wazuh-{event_digest}"

    attributes = {
        "wazuh_alert_id": alert_id,
        "wazuh_manager": manager_name,
        "wazuh_agent_id": agent.get("id"),
        "wazuh_agent_name": agent_name,
        "wazuh_agent_ip": agent.get("ip"),
        "wazuh_rule_id": rule_id,
        "wazuh_rule_level": level,
        "wazuh_rule_description": description,
        "wazuh_rule_groups": rule.get("groups", []),
        "wazuh_rule_mitre": rule.get("mitre", {}),
        "wazuh_decoder": record.get("decoder", {}),
        "wazuh_data": record.get("data", {}),
        "wazuh_location": record.get("location"),
        "wazuh_full_log": record.get("full_log"),
    }

    return SecurityEvent(
        event_id=event_id,
        timestamp=timestamp,
        source_host=agent_name,
        source_type="wazuh",
        event_category="wazuh_alert",
        event_action="alert_generated",
        severity=_severity_from_rule_level(level),
        rule_id=rule_id,
        raw_event_reference=alert_id,
        attributes=attributes,
    )


def parse_wazuh_alert_json(
    line: str,
    *,
    manager_name: str | None = None,
) -> SecurityEvent:
    """Parse and normalize one JSONL Wazuh alert."""

    if not isinstance(line, str) or not line.strip():
        raise ValueError("Wazuh alert JSON line cannot be blank")

    try:
        record = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError("Malformed Wazuh alert JSON") from exc

    if not isinstance(record, dict):
        raise ValueError("Wazuh alert JSON must contain an object")

    return parse_wazuh_alert(record, manager_name=manager_name)
