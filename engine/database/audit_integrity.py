"""Canonical hash-chain integrity for PHYLON security audit events."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable

AUDIT_INTEGRITY_SCHEMA_VERSION = "1.0"
AUDIT_CHAIN_GENESIS_HASH = "0" * 64


class SecurityAuditIntegrityError(ValueError):
    """Raised when a security audit chain is invalid."""


def _canonical_timestamp(value: datetime | str) -> str:
    """Normalize an aware datetime or ISO timestamp to UTC."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Audit timestamps must be timezone-aware")

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    )


def calculate_security_audit_integrity_hash(
    *,
    audit_id: int,
    actor_user_id: str | None,
    target_user_id: str | None,
    action: str,
    outcome: str,
    occurred_at: datetime | str,
    details: dict[str, Any] | str,
    previous_integrity_hash: str,
) -> str:
    """Calculate SHA-256 over one canonical, linked audit record."""
    if isinstance(details, str):
        details = json.loads(details)

    if not isinstance(details, dict):
        raise ValueError("Audit details must be a JSON object")

    if type(audit_id) is not int or audit_id < 1:
        raise ValueError("Audit ID must be a positive integer")

    if (
        not isinstance(previous_integrity_hash, str)
        or len(previous_integrity_hash) != 64
        or any(char not in "0123456789abcdef" for char in previous_integrity_hash)
    ):
        raise ValueError("Previous audit integrity hash must be 64 lowercase hex characters")

    canonical_record = {
        "schema_version": AUDIT_INTEGRITY_SCHEMA_VERSION,
        "id": audit_id,
        "actor_user_id": actor_user_id,
        "target_user_id": target_user_id,
        "action": action,
        "outcome": outcome,
        "occurred_at": _canonical_timestamp(occurred_at),
        "details": details,
        "previous_integrity_hash": previous_integrity_hash,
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


def verify_security_audit_chain(
    records: Iterable[Any],
) -> int:
    """Verify records in ascending ID order and return the verified count."""
    expected_previous_hash = AUDIT_CHAIN_GENESIS_HASH
    expected_id = 1
    verified_count = 0

    for record in records:
        if record.id != expected_id:
            raise SecurityAuditIntegrityError(
                f"Unexpected audit ID: expected {expected_id}, got {record.id}"
            )

        if record.previous_integrity_hash != expected_previous_hash:
            raise SecurityAuditIntegrityError(
                f"Broken audit chain link at record {record.id}"
            )

        expected_hash = calculate_security_audit_integrity_hash(
            audit_id=record.id,
            actor_user_id=record.actor_user_id,
            target_user_id=record.target_user_id,
            action=record.action,
            outcome=record.outcome,
            occurred_at=record.occurred_at,
            details=record.details,
            previous_integrity_hash=record.previous_integrity_hash,
        )

        if record.integrity_hash != expected_hash:
            raise SecurityAuditIntegrityError(
                f"Invalid audit integrity hash at record {record.id}"
            )

        expected_previous_hash = record.integrity_hash
        expected_id += 1
        verified_count += 1

    return verified_count
