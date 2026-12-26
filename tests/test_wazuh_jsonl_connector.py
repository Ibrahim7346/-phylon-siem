import json

import pytest

from engine.connectors.wazuh_jsonl import WazuhJSONLConnector


def make_alert(alert_id):
    return {
        "timestamp": "2026-12-11T10:30:00.000+00:00",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "Multiple authentication failures",
            "groups": ["authentication_failed", "sshd"],
        },
        "agent": {
            "id": "001",
            "name": "ubuntu-endpoint",
            "ip": "192.168.1.20",
        },
        "id": alert_id,
        "full_log": "Failed password for admin",
    }


def json_line(record):
    return json.dumps(record) + "\n"


def test_initial_collection_returns_versioned_checkpoint(tmp_path):
    path = tmp_path / "alerts.json"
    first_line = json_line(make_alert("alert-1"))
    path.write_text(first_line, encoding="utf-8")

    connector = WazuhJSONLConnector(path)
    batch = connector.collect_with_checkpoint({})

    assert len(batch.events) == 1
    assert len(batch.collected_events) == 1

    assert batch.collected_events[0].source_id == connector.source_id
    assert batch.collected_events[0].raw_payload == first_line
    assert batch.collected_events[0].raw_payload_format == "jsonl"

    checkpoint = batch.checkpoint_data
    assert checkpoint["version"] == 1
    assert checkpoint["byte_offset"] == len(first_line.encode("utf-8"))
    assert isinstance(checkpoint["device_id"], int)
    assert isinstance(checkpoint["inode"], int)
    assert len(checkpoint["content_fingerprint"]) == 64


def test_connector_resumes_from_checkpoint(tmp_path):
    path = tmp_path / "alerts.json"
    first_line = json_line(make_alert("alert-1"))
    path.write_text(first_line, encoding="utf-8")

    connector = WazuhJSONLConnector(path)

    first = connector.collect_with_checkpoint({})
    assert len(first.events) == 1

    second_line = json_line(make_alert("alert-2"))
    with path.open("a", encoding="utf-8") as file:
        file.write(second_line)

    second = connector.collect_with_checkpoint(first.checkpoint_data)

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"

    assert second.checkpoint_data["byte_offset"] == (
        len(first_line.encode("utf-8"))
        + len(second_line.encode("utf-8"))
    )

    third = connector.collect_with_checkpoint(second.checkpoint_data)

    assert third.events == []
    assert third.collected_events == []
    assert third.checkpoint_data == second.checkpoint_data


def test_connector_preserves_incomplete_final_record(tmp_path):
    path = tmp_path / "alerts.json"
    complete_line = json_line(make_alert("alert-1"))
    incomplete_line = json.dumps(make_alert("alert-2"))

    path.write_text(
        complete_line + incomplete_line,
        encoding="utf-8",
    )

    connector = WazuhJSONLConnector(path)
    first = connector.collect_with_checkpoint({})

    assert len(first.events) == 1
    assert first.events[0].raw_event_reference == "alert-1"
    assert first.checkpoint_data["byte_offset"] == len(
        complete_line.encode("utf-8")
    )

    with path.open("a", encoding="utf-8") as file:
        file.write("\n")

    second = connector.collect_with_checkpoint(first.checkpoint_data)

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"


def test_connector_recovers_after_file_replacement(tmp_path):
    path = tmp_path / "alerts.json"
    replacement = tmp_path / "replacement.jsonl"

    path.write_text(
        json_line(make_alert("alert-1")),
        encoding="utf-8",
    )

    connector = WazuhJSONLConnector(path)
    first = connector.collect_with_checkpoint({})

    replacement.write_text(
        json_line(make_alert("alert-2")),
        encoding="utf-8",
    )
    replacement.replace(path)

    second = connector.collect_with_checkpoint(first.checkpoint_data)

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"


@pytest.mark.parametrize(
    "checkpoint",
    [
        {"unknown": "field"},
        {"version": 1},
        {
            "version": 2,
            "byte_offset": 0,
            "device_id": None,
            "inode": None,
            "content_fingerprint": None,
        },
        {
            "version": 1,
            "byte_offset": -1,
            "device_id": None,
            "inode": None,
            "content_fingerprint": None,
        },
        {
            "version": 1,
            "byte_offset": True,
            "device_id": None,
            "inode": None,
            "content_fingerprint": None,
        },
        {
            "version": 1,
            "byte_offset": 0,
            "device_id": -1,
            "inode": None,
            "content_fingerprint": None,
        },
        {
            "version": 1,
            "byte_offset": 0,
            "device_id": None,
            "inode": "invalid",
            "content_fingerprint": None,
        },
        {
            "version": 1,
            "byte_offset": 0,
            "device_id": None,
            "inode": None,
            "content_fingerprint": "not-a-sha256",
        },
    ],
)
def test_rejects_invalid_checkpoint_before_opening_file(
    tmp_path,
    checkpoint,
):
    path = tmp_path / "does-not-exist.json"
    connector = WazuhJSONLConnector(path)

    with pytest.raises(ValueError):
        connector.collect_with_checkpoint(checkpoint)


def test_rejects_non_dictionary_checkpoint(tmp_path):
    connector = WazuhJSONLConnector(tmp_path / "alerts.json")

    with pytest.raises(TypeError, match="dictionary"):
        connector.collect_with_checkpoint([])
