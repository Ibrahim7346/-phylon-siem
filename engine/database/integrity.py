"""Canonical integrity hashing for persisted PHYLON event records."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Mapping


def _canonical_timestamp(value: datetime | str) -> str:
    """Normalize an aware datetime or ISO timestamp to UTC."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Event timestamps must be timezone-aware")

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    )


def calculate_event_record_integrity_hash(
    *,
    event_id: str,
    source_id: str,
    source_record_id: str,
    source_type: str,
    event_timestamp: datetime | str,
    received_at: datetime | str,
    raw_payload: str,
    raw_payload_format: str,
    normalized_payload: Mapping[str, Any] | str,
    content_hash: str,
    schema_version: str,
) -> str:
    """Calculate SHA-256 over the canonical complete event record."""
    if isinstance(normalized_payload, str):
        normalized_payload = json.loads(normalized_payload)

    if not isinstance(normalized_payload, Mapping):
        raise ValueError("Normalized event payload must be a JSON object")

    canonical_record = {
        "event_id": event_id,
        "source_id": source_id,
        "source_record_id": source_record_id,
        "source_type": source_type,
        "event_timestamp": _canonical_timestamp(event_timestamp),
        "received_at": _canonical_timestamp(received_at),
        "raw_payload": raw_payload,
        "raw_payload_format": raw_payload_format,
        "normalized_payload": normalized_payload,
        "content_hash": content_hash,
        "schema_version": schema_version,
    }

    canonical_json = json.dumps(
        canonical_record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    return hashlib.sha256(
        canonical_json.encode("utf-8")
    ).hexdigest()
