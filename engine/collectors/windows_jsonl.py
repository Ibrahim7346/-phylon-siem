import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent
from engine.normalizers.windows_event import parse_windows_event_json


@dataclass(frozen=True)
class WindowsJSONLCollectedBatch:
    """Windows events and the next safe JSONL file checkpoint."""

    events: list[SecurityEvent]
    device_id: int
    inode: int
    next_offset: int
    content_fingerprint: str
    collected_events: list[CollectedEvent] = field(default_factory=list)


class WindowsJSONLCollector:
    """Incrementally collect normalized Windows events from a JSONL file."""

    def __init__(self, jsonl_path: str | Path) -> None:
        self.jsonl_path = Path(jsonl_path)

    @property
    def source_id(self) -> str:
        return f"windows-jsonl:{self.jsonl_path.resolve()}"

    def collect(self) -> list[SecurityEvent]:
        """Read all currently complete JSONL records."""

        return self.collect_incremental().events

    def collect_incremental(
        self,
        *,
        byte_offset: int = 0,
        device_id: int | None = None,
        inode: int | None = None,
        content_fingerprint: str | None = None,
    ) -> WindowsJSONLCollectedBatch:
        """Read complete newline-terminated records from a validated offset."""

        if byte_offset < 0:
            raise ValueError("byte_offset cannot be negative")

        fingerprint_window = 4096

        with self.jsonl_path.open("rb") as jsonl_file:
            file_stat = os.fstat(jsonl_file.fileno())
            current_device = file_stat.st_dev
            current_inode = file_stat.st_ino

            identity_changed = (
                device_id != current_device or inode != current_inode
            )

            if byte_offset > file_stat.st_size:
                start_offset = 0
            elif content_fingerprint is not None and byte_offset > 0:
                # Device/inode values can change after a shared-folder remount.
                # Validate the saved content before deciding whether to replay.
                fingerprint_start = max(
                    0, byte_offset - fingerprint_window
                )
                jsonl_file.seek(fingerprint_start)
                previous_data = jsonl_file.read(
                    byte_offset - fingerprint_start
                )
                actual_fingerprint = hashlib.sha256(
                    previous_data
                ).hexdigest()

                start_offset = (
                    byte_offset
                    if actual_fingerprint == content_fingerprint
                    else 0
                )
            elif identity_changed:
                start_offset = 0
            else:
                start_offset = byte_offset

            jsonl_file.seek(start_offset)
            data = jsonl_file.read()

            last_newline = data.rfind(b"\n")

            if last_newline == -1:
                complete_data = b""
                next_offset = start_offset
            else:
                complete_data = data[: last_newline + 1]
                next_offset = start_offset + last_newline + 1

            fingerprint_start = max(0, next_offset - fingerprint_window)
            jsonl_file.seek(fingerprint_start)
            fingerprint_data = jsonl_file.read(
                next_offset - fingerprint_start
            )
            next_fingerprint = hashlib.sha256(
                fingerprint_data
            ).hexdigest()

        events: list[SecurityEvent] = []
        collected_events: list[CollectedEvent] = []
        position = start_offset

        for raw_line in complete_data.splitlines(keepends=True):
            line_start = position
            position += len(raw_line)

            if not raw_line.strip():
                continue

            line = raw_line.decode("utf-8", errors="strict")
            event = parse_windows_event_json(line)

            if event is not None:
                events.append(event)
                collected_events.append(
                    CollectedEvent.from_source(
                        security_event=event,
                        raw_payload=line,
                        raw_payload_format="jsonl",
                        source_id=self.source_id,
                        source_record_id=(
                            f"{current_device}:{current_inode}:{line_start}"
                        ),
                    )
                )

        return WindowsJSONLCollectedBatch(
            events=events,
            device_id=current_device,
            inode=current_inode,
            next_offset=next_offset,
            content_fingerprint=next_fingerprint,
            collected_events=collected_events,
        )
