from copy import deepcopy
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from engine.database.audit_integrity import (
    AUDIT_CHAIN_GENESIS_HASH,
    SecurityAuditIntegrityError,
    calculate_security_audit_integrity_hash,
    verify_security_audit_chain,
)


@pytest.fixture
def audit_record():
    return {
        "audit_id": 1,
        "actor_user_id": "actor-001",
        "target_user_id": "target-001",
        "action": "analyst_created",
        "outcome": "success",
        "occurred_at": datetime(
            2026, 12, 16, 1, 30, 15, 123456,
            tzinfo=timezone.utc,
        ),
        "details": {"role": "analyst", "username": "test-user"},
        "previous_integrity_hash": AUDIT_CHAIN_GENESIS_HASH,
    }


def calculate(record):
    return calculate_security_audit_integrity_hash(**record)


def make_chain(records):
    chain = []
    previous_hash = AUDIT_CHAIN_GENESIS_HASH

    for record in records:
        values = deepcopy(record)
        values["audit_id"] = len(chain) + 1
        values["previous_integrity_hash"] = previous_hash
        digest = calculate(values)

        chain.append(
            SimpleNamespace(
                id=values["audit_id"],
                actor_user_id=values["actor_user_id"],
                target_user_id=values["target_user_id"],
                action=values["action"],
                outcome=values["outcome"],
                occurred_at=values["occurred_at"],
                details=values["details"],
                previous_integrity_hash=previous_hash,
                integrity_hash=digest,
            )
        )
        previous_hash = digest

    return chain


def test_audit_hash_is_deterministic(audit_record):
    assert calculate(audit_record) == calculate(audit_record)


def test_audit_hash_ignores_json_object_key_order(audit_record):
    reordered = deepcopy(audit_record)
    reordered["details"] = {
        "username": "test-user",
        "role": "analyst",
    }

    assert calculate(audit_record) == calculate(reordered)


def test_audit_hash_normalizes_equivalent_utc_timestamps(audit_record):
    equivalent = deepcopy(audit_record)
    equivalent["occurred_at"] = "2026-12-16T02:30:15.123456+01:00"

    assert calculate(audit_record) == calculate(equivalent)


@pytest.mark.parametrize(
    "field,value",
    [
        ("audit_id", 2),
        ("actor_user_id", "actor-002"),
        ("target_user_id", "target-002"),
        ("action", "analyst_disabled"),
        ("outcome", "failure"),
        (
            "occurred_at",
            datetime(2026, 12, 16, 1, 30, 16, tzinfo=timezone.utc),
        ),
        ("details", {"role": "admin"}),
        ("previous_integrity_hash", "a" * 64),
    ],
)
def test_changing_any_audit_field_changes_hash(audit_record, field, value):
    modified = deepcopy(audit_record)
    modified[field] = value

    assert calculate(audit_record) != calculate(modified)


def test_naive_audit_timestamp_is_rejected(audit_record):
    modified = deepcopy(audit_record)
    modified["occurred_at"] = datetime(2026, 12, 16, 1, 30, 15)

    with pytest.raises(ValueError, match="timezone-aware"):
        calculate(modified)


def test_audit_details_can_be_loaded_from_json(audit_record):
    import json

    serialized = deepcopy(audit_record)
    serialized["details"] = json.dumps(serialized["details"])

    assert calculate(audit_record) == calculate(serialized)


@pytest.mark.parametrize(
    "details",
    [
        [],
        "[]",
        {"value": float("nan")},
        {"value": float("inf")},
    ],
)
def test_invalid_audit_details_are_rejected(audit_record, details):
    modified = deepcopy(audit_record)
    modified["details"] = details

    with pytest.raises(ValueError):
        calculate(modified)


def test_invalid_previous_hash_is_rejected(audit_record):
    modified = deepcopy(audit_record)
    modified["previous_integrity_hash"] = "not-a-valid-hash"

    with pytest.raises(ValueError, match="64 lowercase hex"):
        calculate(modified)


def test_empty_audit_chain_is_valid():
    assert verify_security_audit_chain([]) == 0


def test_valid_audit_chain_is_verified():
    records = make_chain(
        [
            {
                **{
                    key: value
                    for key, value in {
                        "actor_user_id": "actor-001",
                        "target_user_id": None,
                        "action": "login_succeeded",
                        "outcome": "success",
                        "occurred_at": datetime(
                            2026, 12, 16, 1, 30, tzinfo=timezone.utc
                        ),
                        "details": {},
                    }.items()
                }
            },
            {
                "actor_user_id": "actor-001",
                "target_user_id": "target-001",
                "action": "analyst_created",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 31, tzinfo=timezone.utc
                ),
                "details": {"role": "analyst"},
            },
        ]
    )

    assert verify_security_audit_chain(records) == 2


def test_chain_verification_rejects_modified_record():
    records = make_chain(
        [
            {
                "actor_user_id": None,
                "target_user_id": None,
                "action": "login_succeeded",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 30, tzinfo=timezone.utc
                ),
                "details": {},
            }
        ]
    )
    records[0].details["tampered"] = True

    with pytest.raises(SecurityAuditIntegrityError, match="Invalid audit integrity hash"):
        verify_security_audit_chain(records)


def test_chain_verification_rejects_broken_link():
    records = make_chain(
        [
            {
                "actor_user_id": None,
                "target_user_id": None,
                "action": "login_succeeded",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 30, tzinfo=timezone.utc
                ),
                "details": {},
            },
            {
                "actor_user_id": None,
                "target_user_id": None,
                "action": "logout_succeeded",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 31, tzinfo=timezone.utc
                ),
                "details": {},
            },
        ]
    )
    records[1].previous_integrity_hash = "a" * 64

    with pytest.raises(SecurityAuditIntegrityError, match="Broken audit chain link"):
        verify_security_audit_chain(records)


def test_chain_verification_rejects_missing_or_reordered_ids():
    records = make_chain(
        [
            {
                "actor_user_id": None,
                "target_user_id": None,
                "action": "login_succeeded",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 30, tzinfo=timezone.utc
                ),
                "details": {},
            },
            {
                "actor_user_id": None,
                "target_user_id": None,
                "action": "logout_succeeded",
                "outcome": "success",
                "occurred_at": datetime(
                    2026, 12, 16, 1, 31, tzinfo=timezone.utc
                ),
                "details": {},
            },
        ]
    )

    with pytest.raises(SecurityAuditIntegrityError, match="Unexpected audit ID"):
        verify_security_audit_chain(records[::-1])
