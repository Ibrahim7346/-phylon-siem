import json
import subprocess

import pytest

from engine.collectors.linux_systemd import LinuxSystemdJournalCollector


STARTED_MESSAGE_ID = "39f53479d3a045ac8e11786248231fbf"


def make_entry(cursor="cursor-1", message_id=STARTED_MESSAGE_ID):
    return {
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": "1795293408526333",
        "_HOSTNAME": "ubuntu",
        "_BOOT_ID": "test-boot",
        "_COMM": "systemd",
        "_SYSTEMD_UNIT": "init.scope",
        "UNIT": "nginx.service",
        "JOB_TYPE": "start",
        "JOB_RESULT": "done",
        "PRIORITY": "6",
        "MESSAGE_ID": message_id,
        "MESSAGE": "Started nginx.service.",
    }


def make_collector():
    return LinuxSystemdJournalCollector(
        journalctl_path="/fake/journalctl",
        initial_entry_limit=17,
    )


def mock_journal(monkeypatch, stdout="", stderr="", returncode=0):
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))

        if returncode:
            raise subprocess.CalledProcessError(
                returncode,
                command,
                output=stdout,
                stderr=stderr,
            )

        return subprocess.CompletedProcess(
            command,
            returncode,
            stdout=stdout,
            stderr=stderr,
        )

    monkeypatch.setattr(
        "engine.collectors.linux_systemd.subprocess.run",
        fake_run,
    )
    return calls


def test_initial_collection_parses_events_and_final_cursor(monkeypatch):
    entry = make_entry()
    output = (
        json.dumps(entry)
        + "\n"
        + json.dumps(make_entry("cursor-2", "unrelated-message"))
        + "\n"
        + "-- cursor: cursor-2\n"
    )
    calls = mock_journal(monkeypatch, stdout=output)

    batch = make_collector().collect_journal_incremental()

    assert len(batch.events) == 1
    assert batch.events[0].event_action == "service_started"
    assert batch.next_cursor == "cursor-2"

    command, kwargs = calls[0]
    assert command[0] == "/fake/journalctl"
    assert "--no-pager" in command
    assert "--output=json" in command
    assert "--show-cursor" in command
    assert "--lines" in command
    assert "17" in command
    assert kwargs["check"] is True


def test_incremental_collection_uses_after_cursor(monkeypatch):
    entry = make_entry("cursor-2")
    output = json.dumps(entry) + "\n-- cursor: cursor-2\n"
    calls = mock_journal(monkeypatch, stdout=output)

    batch = make_collector().collect_journal_incremental(
        cursor="cursor-1"
    )

    assert len(batch.events) == 1
    assert batch.next_cursor == "cursor-2"

    command, _ = calls[0]
    assert "--after-cursor=cursor-1" in command
    assert "--lines" not in command


def test_empty_incremental_result_preserves_cursor(monkeypatch):
    calls = mock_journal(
        monkeypatch,
        stdout="-- cursor: cursor-1\n",
    )

    batch = make_collector().collect_journal_incremental(
        cursor="cursor-1"
    )

    assert batch.events == []
    assert batch.next_cursor == "cursor-1"
    assert len(calls) == 1


def test_uses_last_entry_cursor_when_marker_is_missing(monkeypatch):
    entry = make_entry("cursor-from-entry")
    calls = mock_journal(
        monkeypatch,
        stdout=json.dumps(entry) + "\n",
    )

    batch = make_collector().collect_journal_incremental()

    assert len(batch.events) == 1
    assert batch.next_cursor == "cursor-from-entry"
    assert len(calls) == 1


def test_malformed_json_raises_runtime_error(monkeypatch):
    mock_journal(monkeypatch, stdout="{invalid json}\n")

    with pytest.raises(RuntimeError, match="Invalid JSON"):
        make_collector().collect_journal_incremental()


def test_journalctl_failure_raises_runtime_error(monkeypatch):
    mock_journal(
        monkeypatch,
        stderr="Failed to seek to cursor",
        returncode=1,
    )

    with pytest.raises(RuntimeError, match="Failed to seek to cursor"):
        make_collector().collect_journal_incremental(
            cursor="expired-cursor"
        )


def test_rejects_empty_cursor():
    with pytest.raises(ValueError, match="cursor"):
        make_collector().collect_journal_incremental(cursor="   ")


def test_rejects_invalid_initial_entry_limit():
    with pytest.raises(ValueError, match="initial_entry_limit"):
        LinuxSystemdJournalCollector(initial_entry_limit=0)


def test_source_id_has_linux_systemd_prefix():
    assert make_collector().source_id.startswith(
        "linux-systemd-journal:"
    )
