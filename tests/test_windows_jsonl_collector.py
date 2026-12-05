import json

import pytest

from engine.collectors.windows_jsonl import WindowsJSONLCollector


def make_record(record_id, username):
    return {
        "computer": "DESKTOP-TEST",
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "event_id": 4624,
        "record_id": record_id,
        "version": 2,
        "time_created_utc": "2026-11-23T10:30:00.000Z",
        "data": {
            "TargetUserName": username,
            "IpAddress": "192.168.1.20",
            "IpPort": "54321",
        },
        "message": "A user successfully logged on.",
    }


def json_line(record):
    return json.dumps(record) + "\n"


def test_collects_complete_jsonl_records(tmp_path):
    path = tmp_path / "windows-events.jsonl"
    path.write_text(
        json_line(make_record(1, "alice"))
        + json_line(make_record(2, "bob")),
        encoding="utf-8",
    )

    batch = WindowsJSONLCollector(path).collect_incremental()

    assert len(batch.events) == 2
    assert [event.username for event in batch.events] == ["alice", "bob"]
    assert batch.events[0].raw_event_reference == "Security:1"


def test_incremental_collection_reads_only_new_records(tmp_path):
    path = tmp_path / "windows-events.jsonl"
    path.write_text(json_line(make_record(1, "alice")), encoding="utf-8")
    collector = WindowsJSONLCollector(path)

    first = collector.collect_incremental()
    assert len(first.events) == 1

    with path.open("a", encoding="utf-8") as file:
        file.write(json_line(make_record(2, "bob")))

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].username == "bob"

    third = collector.collect_incremental(
        byte_offset=second.next_offset,
        device_id=second.device_id,
        inode=second.inode,
        content_fingerprint=second.content_fingerprint,
    )

    assert third.events == []


def test_preserves_incomplete_final_json_record(tmp_path):
    path = tmp_path / "windows-events.jsonl"
    complete = json_line(make_record(1, "alice"))
    partial = json.dumps(make_record(2, "bob"))

    path.write_text(complete + partial, encoding="utf-8")
    collector = WindowsJSONLCollector(path)

    first = collector.collect_incremental()

    assert len(first.events) == 1
    assert first.events[0].username == "alice"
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
    assert second.events[0].username == "bob"


def test_resumes_after_filesystem_identity_change_when_fingerprint_matches(
    tmp_path,
):
    path = tmp_path / "windows-events.jsonl"
    path.write_text(json_line(make_record(1, "alice")), encoding="utf-8")

    collector = WindowsJSONLCollector(path)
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
    path = tmp_path / "windows-events.jsonl"
    replacement = tmp_path / "replacement.jsonl"

    path.write_text(json_line(make_record(1, "alice")), encoding="utf-8")
    collector = WindowsJSONLCollector(path)
    first = collector.collect_incremental()

    replacement.write_text(
        json_line(make_record(2, "bob")),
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
    assert second.events[0].username == "bob"


def test_malformed_complete_record_raises_error(tmp_path):
    path = tmp_path / "windows-events.jsonl"
    path.write_text('{"event_id": }\n', encoding="utf-8")

    with pytest.raises(ValueError, match="Malformed Windows event JSON"):
        WindowsJSONLCollector(path).collect_incremental()


def test_source_id_is_distinct_and_path_based(tmp_path):
    collector = WindowsJSONLCollector(tmp_path / "windows-events.jsonl")

    assert collector.source_id.startswith("windows-jsonl:")
