import json

import pytest

from engine.collectors.wazuh_jsonl import WazuhJSONLCollector
import engine.collectors.wazuh_jsonl as collector_module


def make_alert(alert_id, agent_name="ubuntu-endpoint", manager=None):
    record = {
        "timestamp": "2026-12-11T10:30:00.000+00:00",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "Multiple authentication failures",
            "groups": ["authentication_failed", "sshd"],
        },
        "agent": {
            "id": "001",
            "name": agent_name,
            "ip": "192.168.1.20",
        },
        "id": alert_id,
        "full_log": "Failed password for admin",
    }
    if manager is not None:
        record["manager"] = {"name": manager}
    return record


def json_line(record):
    return json.dumps(record) + "\n"


def test_collects_complete_alerts_and_preserves_evidence(tmp_path):
    path = tmp_path / "alerts.json"
    first_line = json_line(make_alert("alert-1"))
    second_line = json_line(make_alert("alert-2", "linux-host"))
    path.write_text(first_line + second_line, encoding="utf-8")

    batch = WazuhJSONLCollector(path).collect_incremental()

    assert len(batch.events) == 2
    assert batch.events[0].source_type == "wazuh"
    assert batch.events[1].source_host == "linux-host"
    assert len(batch.collected_events) == 2
    assert batch.collected_events[0].raw_payload == first_line
    assert batch.collected_events[0].raw_payload_format == "jsonl"
    assert batch.collected_events[0].content_hash
    assert batch.collected_events[0].source_record_id == (
        "unknown-manager:alert-1"
    )


def test_incremental_collection_reads_only_new_alerts(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(json_line(make_alert("alert-1")), encoding="utf-8")
    collector = WazuhJSONLCollector(path)

    first = collector.collect_incremental()
    assert len(first.events) == 1

    with path.open("a", encoding="utf-8") as file:
        file.write(json_line(make_alert("alert-2")))

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"

    third = collector.collect_incremental(
        byte_offset=second.next_offset,
        device_id=second.device_id,
        inode=second.inode,
        content_fingerprint=second.content_fingerprint,
    )
    assert third.events == []


def test_preserves_incomplete_final_alert(tmp_path):
    path = tmp_path / "alerts.json"
    complete = json_line(make_alert("alert-1"))
    partial = json.dumps(make_alert("alert-2"))
    path.write_text(complete + partial, encoding="utf-8")

    collector = WazuhJSONLCollector(path)
    first = collector.collect_incremental()

    assert len(first.events) == 1
    assert first.next_offset == len(complete.encode("utf-8"))

    with path.open("a", encoding="utf-8") as file:
        file.write("\n")

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"


def test_resumes_after_filesystem_identity_change_when_fingerprint_matches(
    tmp_path,
):
    path = tmp_path / "alerts.json"
    path.write_text(json_line(make_alert("alert-1")), encoding="utf-8")
    collector = WazuhJSONLCollector(path)

    first = collector.collect_incremental()
    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id + 1,
        inode=first.inode + 1,
        content_fingerprint=first.content_fingerprint,
    )

    assert second.events == []
    assert second.next_offset == first.next_offset


def test_resets_after_file_replacement(tmp_path):
    path = tmp_path / "alerts.json"
    replacement = tmp_path / "replacement.jsonl"
    path.write_text(json_line(make_alert("alert-1")), encoding="utf-8")
    collector = WazuhJSONLCollector(path)

    first = collector.collect_incremental()
    replacement.write_text(
        json_line(make_alert("alert-2")),
        encoding="utf-8",
    )
    replacement.replace(path)

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "alert-2"


def test_malformed_complete_alert_raises_error(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text('{"timestamp": }\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Malformed Wazuh alert JSON"):
        WazuhJSONLCollector(path).collect_incremental()


def test_manager_name_fallback_is_used(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(
        json_line(make_alert("alert-1")),
        encoding="utf-8",
    )

    batch = WazuhJSONLCollector(
        path,
        manager_name="configured-manager",
    ).collect_incremental()

    assert batch.events[0].attributes["wazuh_manager"] == (
        "configured-manager"
    )
    assert batch.collected_events[0].source_record_id == (
        "configured-manager:alert-1"
    )


def test_record_manager_takes_precedence_over_fallback(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text(
        json_line(make_alert("alert-1", manager="record-manager")),
        encoding="utf-8",
    )

    batch = WazuhJSONLCollector(
        path,
        manager_name="configured-manager",
    ).collect_incremental()

    assert batch.events[0].attributes["wazuh_manager"] == (
        "record-manager"
    )


def test_source_id_is_path_based_and_distinct(tmp_path):
    first = WazuhJSONLCollector(tmp_path / "alerts-one.json")
    second = WazuhJSONLCollector(tmp_path / "alerts-two.json")

    assert first.source_id.startswith("wazuh-alerts-jsonl:")
    assert first.source_id != second.source_id


def test_rejects_negative_checkpoint(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="byte_offset"):
        WazuhJSONLCollector(path).collect_incremental(byte_offset=-1)


def test_alert_without_id_keeps_source_identity_after_file_rotation(
    tmp_path,
):
    path = tmp_path / "alerts.json"
    replacement = tmp_path / "replacement.jsonl"

    alert = make_alert(None)
    path.write_text(json_line(alert), encoding="utf-8")

    collector = WazuhJSONLCollector(path)
    first = collector.collect_incremental()

    assert len(first.collected_events) == 1
    first_event = first.events[0]
    first_source_record_id = first.collected_events[0].source_record_id

    replacement_alert = make_alert("alert-new")
    replacement.write_text(
        json_line(replacement_alert) + json_line(alert),
        encoding="utf-8",
    )
    replacement.replace(path)

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.collected_events) == 2

    repeated_event = next(
        event for event in second.events
        if event.event_id == first_event.event_id
    )
    repeated_record = next(
        event for event in second.collected_events
        if event.security_event.event_id == first_event.event_id
    )

    assert repeated_event.event_id == first_event.event_id
    assert repeated_record.source_record_id == first_source_record_id


def test_rejects_symbolic_link_alert_path(tmp_path):
    target = tmp_path / "actual-alerts.json"
    link = tmp_path / "alerts.json"

    target.write_text(json_line(make_alert("alert-1")), encoding="utf-8")
    link.symlink_to(target)

    with pytest.raises(OSError):
        WazuhJSONLCollector(link).collect_incremental()


def test_rejects_directory_as_alert_file(tmp_path):
    directory = tmp_path / "alerts"

    directory.mkdir()

    with pytest.raises(ValueError, match="regular file"):
        WazuhJSONLCollector(directory).collect_incremental()

def test_bounded_batch_resumes_from_last_complete_record(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "alerts.json"
    first_line = json_line(make_alert("batch-1"))
    second_line = json_line(make_alert("batch-2"))
    first_bytes = first_line.encode("utf-8")
    second_bytes = second_line.encode("utf-8")

    batch_limit = len(first_bytes) + len(second_bytes) // 2
    assert len(first_bytes) < batch_limit
    assert len(second_bytes) < batch_limit

    monkeypatch.setattr(
        collector_module,
        "MAX_BATCH_BYTES",
        batch_limit,
    )
    monkeypatch.setattr(
        collector_module,
        "MAX_RECORD_BYTES",
        max(len(first_bytes), len(second_bytes)),
    )

    path.write_bytes(first_bytes + second_bytes)
    collector = WazuhJSONLCollector(path)

    first = collector.collect_incremental()

    assert len(first.events) == 1
    assert first.events[0].raw_event_reference == "batch-1"
    assert first.next_offset == len(first_bytes)

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].raw_event_reference == "batch-2"
    assert second.next_offset == len(first_bytes + second_bytes)


def test_rejects_oversized_complete_record(tmp_path, monkeypatch):
    path = tmp_path / "alerts.json"
    encoded = json_line(make_alert("oversized")).encode("utf-8")

    monkeypatch.setattr(
        collector_module,
        "MAX_BATCH_BYTES",
        len(encoded) + 1,
    )
    monkeypatch.setattr(
        collector_module,
        "MAX_RECORD_BYTES",
        len(encoded) - 2,
    )

    path.write_bytes(encoded)

    with pytest.raises(ValueError, match="maximum allowed size"):
        WazuhJSONLCollector(path).collect_incremental()


def test_rejects_oversized_incomplete_record(tmp_path, monkeypatch):
    path = tmp_path / "alerts.json"
    partial = json.dumps(make_alert("oversized-partial")).encode("utf-8")

    monkeypatch.setattr(
        collector_module,
        "MAX_BATCH_BYTES",
        len(partial) + 1,
    )
    monkeypatch.setattr(
        collector_module,
        "MAX_RECORD_BYTES",
        len(partial) - 1,
    )

    path.write_bytes(partial)

    with pytest.raises(ValueError, match="maximum allowed size"):
        WazuhJSONLCollector(path).collect_incremental()
