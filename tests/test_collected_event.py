import hashlib
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent


@pytest.fixture
def security_event():
    return SecurityEvent(
        event_id="test-event-001",
        timestamp=datetime(2026, 11, 25, 12, 0, tzinfo=timezone.utc),
        source_host="test-host",
        source_type="linux_auth",
        event_category="authentication",
        event_action="login_failed",
    )


def make_collected_event(security_event, **overrides):
    values = {
        "security_event": security_event,
        "raw_payload": '  Nov 25 sshd[123]: Failed password for root\n',
        "raw_payload_format": "syslog",
        "source_id": "linux-auth:/var/log/auth.log",
        "source_record_id": "device-inode:123:456",
    }
    values.update(overrides)
    return CollectedEvent.from_source(**values)


def test_from_source_calculates_sha256(security_event):
    raw_payload = "Nov 25 sshd: Failed password\n"

    collected = make_collected_event(
        security_event,
        raw_payload=raw_payload,
    )

    expected_hash = hashlib.sha256(
        raw_payload.encode("utf-8")
    ).hexdigest()

    assert collected.content_hash == expected_hash


def test_original_raw_payload_is_preserved_exactly(security_event):
    raw_payload = '  {"event":"login_failed"}\r\n'

    collected = make_collected_event(
        security_event,
        raw_payload=raw_payload,
        raw_payload_format="jsonl",
    )

    assert collected.raw_payload == raw_payload
    assert collected.raw_payload.endswith("\r\n")
    assert collected.raw_payload.startswith("  ")


def test_source_identifiers_are_preserved_exactly(security_event):
    collected = make_collected_event(
        security_event,
        source_id=" source-with-surrounding-spaces ",
        source_record_id=" record-123 ",
    )

    assert collected.source_id == " source-with-surrounding-spaces "
    assert collected.source_record_id == " record-123 "


@pytest.mark.parametrize("raw_payload", ["", " ", "\n\t"])
def test_rejects_empty_or_whitespace_only_raw_payload(
    security_event,
    raw_payload,
):
    with pytest.raises(ValidationError):
        make_collected_event(
            security_event,
            raw_payload=raw_payload,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_id", ""),
        ("source_id", "   "),
        ("source_record_id", ""),
        ("source_record_id", "   "),
    ],
)
def test_rejects_blank_source_identifiers(
    security_event,
    field,
    value,
):
    with pytest.raises(ValidationError):
        make_collected_event(
            security_event,
            **{field: value},
        )


def test_rejects_unsupported_raw_payload_format(security_event):
    with pytest.raises(ValidationError):
        make_collected_event(
            security_event,
            raw_payload_format="xml",
        )


def test_collected_event_fields_are_frozen(security_event):
    collected = make_collected_event(security_event)

    with pytest.raises(ValidationError):
        collected.source_id = "changed-source"


def test_direct_construction_rejects_hash_that_does_not_match_raw_payload(
    security_event,
):
    collected = make_collected_event(security_event)
    values = collected.model_dump()
    values["content_hash"] = "0" * 64

    with pytest.raises(ValidationError, match="content_hash"):
        CollectedEvent(**values)
