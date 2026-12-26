from copy import deepcopy
from datetime import datetime, timezone

import pytest

from engine.database.integrity import (
    calculate_event_record_integrity_hash,
)


@pytest.fixture
def event_record():
    return {
        "event_id": "event-001",
        "source_id": "linux-auth:test",
        "source_record_id": "record-001",
        "source_type": "linux_auth",
        "event_timestamp": datetime(
            2026, 12, 12, 7, 30, 15, 123456,
            tzinfo=timezone.utc,
        ),
        "received_at": datetime(
            2026, 12, 12, 7, 30, 16, 654321,
            tzinfo=timezone.utc,
        ),
        "raw_payload": '{"message":"authentication failed"}',
        "raw_payload_format": "json",
        "normalized_payload": {
            "username": "analyst",
            "event_type": "authentication_failure",
            "details": {"source_ip": "192.0.2.10"},
        },
        "content_hash": "a" * 64,
        "schema_version": "1.0",
    }


def calculate(record):
    return calculate_event_record_integrity_hash(**record)


def test_event_record_hash_is_deterministic(event_record):
    assert calculate(event_record) == calculate(event_record)


def test_event_record_hash_ignores_json_object_key_order(event_record):
    reordered = deepcopy(event_record)
    reordered["normalized_payload"] = {
        "details": {"source_ip": "192.0.2.10"},
        "event_type": "authentication_failure",
        "username": "analyst",
    }

    assert calculate(event_record) == calculate(reordered)


def test_event_record_hash_normalizes_equivalent_utc_timestamps(
    event_record,
):
    equivalent = deepcopy(event_record)
    equivalent["event_timestamp"] = (
        "2026-12-12T08:30:15.123456+01:00"
    )
    equivalent["received_at"] = (
        "2026-12-12T08:30:16.654321+01:00"
    )

    assert calculate(event_record) == calculate(equivalent)


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_id", "event-002"),
        ("source_id", "linux-auth:other"),
        ("source_record_id", "record-002"),
        ("source_type", "windows_event"),
        ("event_timestamp", datetime(
            2026, 12, 12, 7, 30, 17, tzinfo=timezone.utc
        )),
        ("received_at", datetime(
            2026, 12, 12, 7, 30, 18, tzinfo=timezone.utc
        )),
        ("raw_payload", '{"message":"changed"}'),
        ("raw_payload_format", "text"),
        ("normalized_payload", {"username": "changed"}),
        ("content_hash", "b" * 64),
        ("schema_version", "2.0"),
    ],
)
def test_changing_any_event_record_field_changes_hash(
    event_record,
    field,
    value,
):
    modified = deepcopy(event_record)
    modified[field] = value

    assert calculate(event_record) != calculate(modified)


@pytest.mark.parametrize(
    "field",
    ["event_timestamp", "received_at"],
)
def test_naive_timestamps_are_rejected(event_record, field):
    modified = deepcopy(event_record)
    modified[field] = datetime(2026, 12, 12, 7, 30, 15)

    with pytest.raises(ValueError, match="timezone-aware"):
        calculate(modified)


def test_normalized_payload_can_be_loaded_from_json(event_record):
    import json

    serialized = deepcopy(event_record)
    serialized["normalized_payload"] = json.dumps(
        serialized["normalized_payload"]
    )

    assert calculate(event_record) == calculate(serialized)


def test_non_finite_json_values_are_rejected(event_record):
    modified = deepcopy(event_record)
    modified["normalized_payload"] = {"value": float("nan")}

    with pytest.raises(ValueError):
        calculate(modified)
