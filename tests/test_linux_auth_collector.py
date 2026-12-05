from datetime import timezone
from pathlib import Path

import pytest

from engine.collectors.linux_auth import LinuxAuthLogCollector


def make_collector(path: Path) -> LinuxAuthLogCollector:
    return LinuxAuthLogCollector(
        path,
        year=2026,
        log_timezone=timezone.utc,
    )


def test_collects_valid_ssh_authentication_events(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Accepted publickey for bob from 192.168.1.20 port 54322 ssh2\n",
        encoding="utf-8",
    )

    events = make_collector(log_file).collect()

    assert len(events) == 2
    assert events[0].username == "alice"
    assert events[0].event_action == "login_failed"
    assert events[1].username == "bob"
    assert events[1].event_action == "login_success"


def test_skips_unsupported_and_malformed_entries(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Nov 07 10:30:12 ubuntu sudo: user executed command\n"
        "This is not a valid syslog entry\n"
        "Nov 07 10:31:12 ubuntu sshd[1234]: Connection closed\n",
        encoding="utf-8",
    )

    events = make_collector(log_file).collect()

    assert events == []


def test_collects_iso_timestamp_entries(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "2026-11-07T13:45:01.715795+01:00 ubuntu "
        "sshd[1234]: Failed password for alice "
        "from 192.168.1.10 port 54321 ssh2\n",
        encoding="utf-8",
    )

    events = make_collector(log_file).collect()

    assert len(events) == 1
    assert events[0].username == "alice"
    assert events[0].timestamp.microsecond == 715795
    assert events[0].timestamp.utcoffset().total_seconds() == 3600


def test_duplicate_lines_receive_distinct_stable_event_ids(tmp_path):
    log_file = tmp_path / "auth.log"
    entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    log_file.write_text(entry + entry, encoding="utf-8")

    collector = make_collector(log_file)

    first_read = collector.collect()
    second_read = collector.collect()

    assert len(first_read) == 2
    assert first_read[0].event_id != first_read[1].event_id
    assert [event.event_id for event in first_read] == [
        event.event_id for event in second_read
    ]


def test_empty_file_returns_empty_list(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    assert make_collector(log_file).collect() == []


def test_missing_file_raises_file_not_found_error(tmp_path):
    log_file = tmp_path / "missing.log"

    with pytest.raises(FileNotFoundError):
        make_collector(log_file).collect()


def test_collector_requires_timezone(tmp_path):
    with pytest.raises(ValueError, match="log_timezone"):
        LinuxAuthLogCollector(
            tmp_path / "auth.log",
            year=2026,
            log_timezone=None,
        )


def test_incremental_collection_reads_only_new_entries(tmp_path):
    log_file = tmp_path / "auth.log"
    first_entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    second_entry = (
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Failed password for bob from 192.168.1.20 port 54322 ssh2\n"
    )

    log_file.write_text(first_entry, encoding="utf-8")
    collector = make_collector(log_file)

    first_batch = collector.collect_incremental()

    assert len(first_batch.events) == 1
    assert first_batch.events[0].username == "alice"

    with log_file.open("a", encoding="utf-8") as file:
        file.write(second_entry)

    second_batch = collector.collect_incremental(
        byte_offset=first_batch.next_offset,
        device_id=first_batch.device_id,
        inode=first_batch.inode,
        content_fingerprint=first_batch.content_fingerprint,
    )

    assert len(second_batch.events) == 1
    assert second_batch.events[0].username == "bob"

    third_batch = collector.collect_incremental(
        byte_offset=second_batch.next_offset,
        device_id=second_batch.device_id,
        inode=second_batch.inode,
        content_fingerprint=second_batch.content_fingerprint,
    )

    assert third_batch.events == []


def test_incremental_collection_preserves_incomplete_final_line(tmp_path):
    log_file = tmp_path / "auth.log"
    complete_entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    partial_entry = (
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Failed password for bob from 192.168.1.20"
    )
    remaining_entry = " port 54322 ssh2\n"

    log_file.write_text(
        complete_entry + partial_entry,
        encoding="utf-8",
    )

    collector = make_collector(log_file)
    first_batch = collector.collect_incremental()

    assert len(first_batch.events) == 1
    assert first_batch.events[0].username == "alice"
    assert first_batch.next_offset == len(complete_entry.encode("utf-8"))

    with log_file.open("a", encoding="utf-8") as file:
        file.write(remaining_entry)

    second_batch = collector.collect_incremental(
        byte_offset=first_batch.next_offset,
        device_id=first_batch.device_id,
        inode=first_batch.inode,
        content_fingerprint=first_batch.content_fingerprint,
    )

    assert len(second_batch.events) == 1
    assert second_batch.events[0].username == "bob"


def test_incremental_collection_resets_after_file_replacement(tmp_path):
    log_file = tmp_path / "auth.log"
    replacement_file = tmp_path / "replacement.log"

    first_entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    second_entry = (
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Failed password for bob from 192.168.1.20 port 54322 ssh2\n"
    )

    log_file.write_text(first_entry, encoding="utf-8")
    collector = make_collector(log_file)
    first_batch = collector.collect_incremental()

    replacement_file.write_text(second_entry, encoding="utf-8")
    replacement_file.replace(log_file)

    second_batch = collector.collect_incremental(
        byte_offset=first_batch.next_offset,
        device_id=first_batch.device_id,
        inode=first_batch.inode,
        content_fingerprint=first_batch.content_fingerprint,
    )

    assert len(second_batch.events) == 1
    assert second_batch.events[0].username == "bob"
    assert second_batch.next_offset == len(second_entry.encode("utf-8"))


def test_incremental_collection_resets_after_truncation(tmp_path):
    log_file = tmp_path / "auth.log"

    first_entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    shorter_entry = (
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Failed password for bob from 192.168.1.20 port 54322 ssh2\n"
    )

    log_file.write_text(first_entry + first_entry, encoding="utf-8")
    collector = make_collector(log_file)

    first_batch = collector.collect_incremental()
    assert len(first_batch.events) == 2

    log_file.write_text(shorter_entry, encoding="utf-8")

    second_batch = collector.collect_incremental(
        byte_offset=first_batch.next_offset,
        device_id=first_batch.device_id,
        inode=first_batch.inode,
        content_fingerprint=first_batch.content_fingerprint,
    )

    assert len(second_batch.events) == 1
    assert second_batch.events[0].username == "bob"


def test_incremental_collection_detects_truncation_followed_by_regrowth(
    tmp_path,
):
    log_file = tmp_path / "auth.log"

    first_entry = (
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
    )
    replacement_entry = (
        "Nov 07 10:31:12 ubuntu sshd[1235]: "
        "Failed password for bob from 192.168.1.20 port 54322 ssh2\n"
    )

    log_file.write_text(first_entry * 2, encoding="utf-8")
    collector = make_collector(log_file)

    first_batch = collector.collect_incremental()
    previous_offset = first_batch.next_offset

    # Truncate and rewrite the same file with enough data to exceed
    # the previous checkpoint.
    log_file.write_text(
        replacement_entry * 4,
        encoding="utf-8",
    )

    assert log_file.stat().st_size > previous_offset

    second_batch = collector.collect_incremental(
        byte_offset=previous_offset,
        device_id=first_batch.device_id,
        inode=first_batch.inode,
        content_fingerprint=first_batch.content_fingerprint,
    )

    assert len(second_batch.events) == 4
    assert all(event.username == "bob" for event in second_batch.events)
