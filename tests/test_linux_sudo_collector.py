from datetime import timezone
from pathlib import Path

import pytest

from engine.collectors.linux_sudo import LinuxSudoLogCollector


def make_collector(path: Path) -> LinuxSudoLogCollector:
    return LinuxSudoLogCollector(
        path,
        year=2026,
        log_timezone=timezone.utc,
    )


def sudo_entry(username="alice", command="/usr/bin/id"):
    return (
        "Nov 07 10:30:12 ubuntu sudo[1234]: "
        f"{username} : TTY=pts/0 ; PWD=/home/{username} ; "
        f"USER=root ; COMMAND={command}\n"
    )


def test_collects_valid_sudo_events(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        sudo_entry()
        + "Nov 07 10:31:12 ubuntu sudo[1235]: "
        "pam_unix(sudo:session): session opened for "
        "user root(uid=0) by alice(uid=1000)\n",
        encoding="utf-8",
    )

    events = make_collector(log_file).collect()

    assert len(events) == 2
    assert events[0].event_action == "sudo_command"
    assert events[0].username == "alice"
    assert events[1].event_action == "sudo_session_opened"


def test_ignores_ssh_and_unrelated_entries(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Nov 07 10:30:12 ubuntu sshd[1234]: "
        "Failed password for alice from 192.168.1.10 port 54321 ssh2\n"
        "This is malformed\n",
        encoding="utf-8",
    )

    assert make_collector(log_file).collect() == []


def test_duplicate_lines_receive_distinct_stable_ids(tmp_path):
    log_file = tmp_path / "auth.log"
    entry = sudo_entry()
    log_file.write_text(entry + entry, encoding="utf-8")

    collector = make_collector(log_file)
    first = collector.collect()
    second = collector.collect()

    assert len(first) == 2
    assert first[0].event_id != first[1].event_id
    assert [event.event_id for event in first] == [
        event.event_id for event in second
    ]


def test_empty_file_returns_empty_list(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("", encoding="utf-8")

    assert make_collector(log_file).collect() == []


def test_missing_file_raises_file_not_found_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        make_collector(tmp_path / "missing.log").collect()


def test_collector_requires_timezone(tmp_path):
    with pytest.raises(ValueError, match="log_timezone"):
        LinuxSudoLogCollector(
            tmp_path / "auth.log",
            year=2026,
            log_timezone=None,
        )


def test_sudo_and_auth_have_independent_source_ids(tmp_path):
    from engine.collectors.linux_auth import LinuxAuthLogCollector

    path = tmp_path / "auth.log"

    sudo = make_collector(path)
    auth = LinuxAuthLogCollector(
        path,
        year=2026,
        log_timezone=timezone.utc,
    )

    assert sudo.source_id != auth.source_id
    assert sudo.source_id.startswith("linux-sudo:")
    assert auth.source_id.startswith("linux-auth:")


def test_incremental_collection_reads_only_new_sudo_events(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(sudo_entry("alice"), encoding="utf-8")

    collector = make_collector(log_file)
    first = collector.collect_incremental()

    assert len(first.events) == 1
    assert first.events[0].username == "alice"

    with log_file.open("a", encoding="utf-8") as file:
        file.write(sudo_entry("bob"))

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


def test_incremental_collection_preserves_incomplete_final_line(tmp_path):
    log_file = tmp_path / "auth.log"
    complete = sudo_entry("alice")
    partial = sudo_entry("bob").rstrip("\n")

    log_file.write_text(complete + partial, encoding="utf-8")

    collector = make_collector(log_file)
    first = collector.collect_incremental()

    assert len(first.events) == 1
    assert first.events[0].username == "alice"
    assert first.next_offset == len(complete.encode("utf-8"))

    with log_file.open("a", encoding="utf-8") as file:
        file.write("\n")

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].username == "bob"


def test_incremental_collection_resets_after_file_replacement(tmp_path):
    log_file = tmp_path / "auth.log"
    replacement = tmp_path / "replacement.log"

    log_file.write_text(sudo_entry("alice"), encoding="utf-8")
    collector = make_collector(log_file)
    first = collector.collect_incremental()

    replacement.write_text(sudo_entry("bob"), encoding="utf-8")
    replacement.replace(log_file)

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].username == "bob"


def test_incremental_collection_resets_after_truncation(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(sudo_entry("alice") * 3, encoding="utf-8")

    collector = make_collector(log_file)
    first = collector.collect_incremental()

    log_file.write_text(sudo_entry("bob"), encoding="utf-8")

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 1
    assert second.events[0].username == "bob"


def test_incremental_collection_detects_truncation_followed_by_regrowth(
    tmp_path,
):
    log_file = tmp_path / "auth.log"
    log_file.write_text(sudo_entry("alice") * 2, encoding="utf-8")

    collector = make_collector(log_file)
    first = collector.collect_incremental()

    log_file.write_text(sudo_entry("bob") * 4, encoding="utf-8")

    assert log_file.stat().st_size > first.next_offset

    second = collector.collect_incremental(
        byte_offset=first.next_offset,
        device_id=first.device_id,
        inode=first.inode,
        content_fingerprint=first.content_fingerprint,
    )

    assert len(second.events) == 4
    assert all(event.username == "bob" for event in second.events)
