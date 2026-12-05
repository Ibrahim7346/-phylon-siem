import json
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent
from engine.normalizers.linux_systemd import parse_linux_systemd_entry


@dataclass(frozen=True)
class JournalCollectedBatch:
    """Events collected from journald and the next safe cursor."""

    events: list[SecurityEvent]
    next_cursor: str | None
    collected_events: list[CollectedEvent] = field(default_factory=list)


class LinuxSystemdJournalCollector:
    """Collect relevant Linux systemd events using journal cursors."""

    def __init__(
        self,
        journalctl_path: str | Path = "/usr/bin/journalctl",
        *,
        initial_entry_limit: int = 5000,
    ) -> None:
        if initial_entry_limit < 1:
            raise ValueError("initial_entry_limit must be at least 1")

        self.journalctl_path = str(journalctl_path)
        self.initial_entry_limit = initial_entry_limit

    @property
    def source_id(self) -> str:
        """Return a stable checkpoint identity for this host."""

        machine_id_path = Path("/etc/machine-id")

        try:
            machine_id = machine_id_path.read_text(
                encoding="utf-8"
            ).strip()
        except OSError:
            machine_id = ""

        identity = machine_id or socket.gethostname() or "local"
        return f"linux-systemd-journal:{identity}"

    def _run_journalctl(
        self,
        *,
        cursor: str | None,
    ) -> str:
        command = [
            self.journalctl_path,
            "--no-pager",
            "--output=json",
            "--show-cursor",
        ]

        if cursor is None:
            command.extend(["--lines", str(self.initial_entry_limit)])
        else:
            command.append(f"--after-cursor={cursor}")

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            detail = (exc.stderr or exc.stdout or "").strip()
            message = "journalctl failed while collecting systemd events"

            if detail:
                message = f"{message}: {detail}"

            raise RuntimeError(message) from exc

        return result.stdout

    def collect_journal_incremental(
        self,
        *,
        cursor: str | None = None,
    ) -> JournalCollectedBatch:
        """Collect entries after a cursor, or a bounded initial journal tail."""

        if cursor is not None and (
            not isinstance(cursor, str) or not cursor.strip()
        ):
            raise ValueError("cursor must be a non-empty string or None")

        output = self._run_journalctl(cursor=cursor)

        events: list[SecurityEvent] = []
        collected_events: list[CollectedEvent] = []
        next_cursor = cursor
        last_entry_cursor: str | None = None

        for line_number, raw_line in enumerate(
            output.splitlines(keepends=True), start=1
        ):
            line = raw_line.strip()

            if not line:
                continue

            if line.startswith("-- cursor:"):
                marker_cursor = line.partition(":")[2].strip()

                if marker_cursor:
                    next_cursor = marker_cursor

                continue

            try:
                entry: Any = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"Invalid JSON from journalctl on output line "
                    f"{line_number}"
                ) from exc

            if not isinstance(entry, dict):
                raise RuntimeError(
                    f"Unexpected journal entry on output line {line_number}"
                )

            entry_cursor = entry.get("__CURSOR")

            if isinstance(entry_cursor, str) and entry_cursor:
                last_entry_cursor = entry_cursor

            event = parse_linux_systemd_entry(entry)

            if event is not None:
                if not isinstance(entry_cursor, str) or not entry_cursor:
                    raise RuntimeError(
                        "Supported journal event is missing __CURSOR"
                    )

                events.append(event)
                collected_events.append(
                    CollectedEvent.from_source(
                        security_event=event,
                        raw_payload=raw_line,
                        raw_payload_format="json",
                        source_id=self.source_id,
                        source_record_id=entry_cursor,
                    )
                )

        if next_cursor is None:
            next_cursor = last_entry_cursor

        return JournalCollectedBatch(
            events=events,
            next_cursor=next_cursor,
            collected_events=collected_events,
        )
