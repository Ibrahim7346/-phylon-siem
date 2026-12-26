"""Incrementally collect Wazuh JSON alerts from a JSONL file."""

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent
from engine.normalizers.wazuh_alert import parse_wazuh_alert_json


MAX_BATCH_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 256 * 1024


@dataclass(frozen=True)
class WazuhJSONLCollectedBatch:
    """Wazuh alerts and the next safe JSONL file checkpoint."""

    events: list[SecurityEvent]
    device_id: int
    inode: int
    next_offset: int
    content_fingerprint: str
    collected_events: list[CollectedEvent] = field(default_factory=list)


class WazuhJSONLCollector:
    """Incrementally collect Wazuh alerts from alerts.json."""

    def __init__(
        self,
        jsonl_path: str | Path,
        *,
        manager_name: str | None = None,
    ) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.manager_name = manager_name

    @property
    def source_id(self) -> str:
        return f"wazuh-alerts-jsonl:{self.jsonl_path.resolve()}"

    def _open_alert_file(self) -> BinaryIO:
        """Open a regular alert file without following a final symlink."""

        flags = (
            os.O_RDONLY
            | os.O_CLOEXEC
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_NOCTTY
        )
        file_descriptor = os.open(self.jsonl_path, flags)

        try:
            file_stat = os.fstat(file_descriptor)
            if not stat.S_ISREG(file_stat.st_mode):
                raise ValueError(
                    "Wazuh alert path must refer to a regular file"
                )

            return os.fdopen(file_descriptor, "rb")
        except BaseException:
            os.close(file_descriptor)
            raise

    def collect(self) -> list[SecurityEvent]:
        """Read all currently complete Wazuh alert records."""

        return self.collect_incremental().events

    def collect_incremental(
        self,
        *,
        byte_offset: int = 0,
        device_id: int | None = None,
        inode: int | None = None,
        content_fingerprint: str | None = None,
    ) -> WazuhJSONLCollectedBatch:
        """Read complete newline-terminated Wazuh alerts."""

        if byte_offset < 0:
            raise ValueError("byte_offset cannot be negative")

        fingerprint_window = 4096

        with self._open_alert_file() as jsonl_file:
            file_stat = os.fstat(jsonl_file.fileno())
            current_device = file_stat.st_dev
            current_inode = file_stat.st_ino

            identity_changed = (
                device_id != current_device or inode != current_inode
            )

            if byte_offset > file_stat.st_size:
                start_offset = 0
            elif content_fingerprint is not None and byte_offset > 0:
                fingerprint_start = max(
                    0,
                    byte_offset - fingerprint_window,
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
            data = jsonl_file.read(MAX_BATCH_BYTES)

            last_newline = data.rfind(b"\n")

            if last_newline == -1:
                complete_data = b""
                trailing_data = data
                next_offset = start_offset
            else:
                complete_data = data[:last_newline + 1]
                trailing_data = data[last_newline + 1:]
                next_offset = start_offset + last_newline + 1

            for raw_line in complete_data.splitlines(keepends=True):
                record_data = raw_line[:-1]
                if record_data.endswith(b"\r"):
                    record_data = record_data[:-1]
                if len(record_data) > MAX_RECORD_BYTES:
                    raise ValueError(
                        "Wazuh JSONL record exceeds the maximum allowed size"
                    )

            if len(trailing_data) > MAX_RECORD_BYTES:
                raise ValueError(
                    "Wazuh JSONL record exceeds the maximum allowed size"
                )

            fingerprint_start = max(
                0,
                next_offset - fingerprint_window,
            )
            jsonl_file.seek(fingerprint_start)
            fingerprint_data = jsonl_file.read(
                next_offset - fingerprint_start
            )
            next_fingerprint = hashlib.sha256(
                fingerprint_data
            ).hexdigest()

        events: list[SecurityEvent] = []
        collected_events: list[CollectedEvent] = []
        for raw_line in complete_data.splitlines(keepends=True):

            if not raw_line.strip():
                continue

            line = raw_line.decode("utf-8", errors="strict")
            event = parse_wazuh_alert_json(
                line,
                manager_name=self.manager_name,
            )

            events.append(event)
            collected_events.append(
                CollectedEvent.from_source(
                    security_event=event,
                    raw_payload=line,
                    raw_payload_format="jsonl",
                    source_id=self.source_id,
                    source_record_id=(
                        f"{event.attributes['wazuh_manager']}:"
                        f"{event.raw_event_reference}"
                        if event.raw_event_reference
                        else f"{event.attributes['wazuh_manager']}:{event.event_id}"
                    ),
                )
            )

        return WazuhJSONLCollectedBatch(
            events=events,
            device_id=current_device,
            inode=current_inode,
            next_offset=next_offset,
            content_fingerprint=next_fingerprint,
            collected_events=collected_events,
        )
