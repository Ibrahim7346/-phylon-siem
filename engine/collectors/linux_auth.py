import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path
from datetime import tzinfo

from engine.models.collected_event import CollectedEvent
from engine.models.event import SecurityEvent
from engine.normalizers.linux_auth import parse_linux_auth_line


@dataclass(frozen=True)
class CollectedBatch:
    """Events collected from a file and the next safe checkpoint."""

    events: list[SecurityEvent]
    device_id: int
    inode: int
    next_offset: int
    content_fingerprint: str
    collected_events: list[CollectedEvent] = field(default_factory=list)


class LinuxAuthLogCollector:
    """Read and normalize SSH authentication events from a Linux log file."""

    def __init__(
        self,
        log_path: str | Path = "/var/log/auth.log",
        *,
        year: int,
        log_timezone: tzinfo,
    ) -> None:
        if log_timezone is None:
            raise ValueError("log_timezone must be provided")

        self.log_path = Path(log_path)
        self.year = year
        self.log_timezone = log_timezone

    @property
    def source_id(self) -> str:
        """Return the unique checkpoint identity for this collector."""
        return f"linux-auth:{self.log_path.resolve()}"

    def _create_event(self, line: str) -> SecurityEvent | None:
        return parse_linux_auth_line(
            line,
            year=self.year,
            log_timezone=self.log_timezone,
        )

    def collect(self) -> list[SecurityEvent]:
        """Read the file once and return its supported SSH events."""

        events = []

        with self.log_path.open(
            "r",
            encoding="utf-8",
            errors="replace",
        ) as log_file:
            for line_number, line in enumerate(log_file, start=1):
                event = self._create_event(line)

                if event is None:
                    continue

                unique_id = hashlib.sha256(
                    (
                        f"{event.event_id}|"
                        f"{self.log_path.resolve()}|"
                        f"{line_number}"
                    ).encode("utf-8")
                ).hexdigest()

                events.append(
                    event.model_copy(
                        update={"event_id": f"linux-auth-{unique_id}"}
                    )
                )

        return events

    def collect_incremental(
        self,
        *,
        byte_offset: int = 0,
        device_id: int | None = None,
        inode: int | None = None,
        content_fingerprint: str | None = None,
    ) -> CollectedBatch:
        """Collect complete log lines using a validated file checkpoint."""

        if byte_offset < 0:
            raise ValueError("byte_offset cannot be negative")

        fingerprint_window = 4096

        with self.log_path.open("rb") as log_file:
            file_stat = os.fstat(log_file.fileno())

            current_device = file_stat.st_dev
            current_inode = file_stat.st_ino

            identity_changed = (
                device_id != current_device
                or inode != current_inode
            )

            if identity_changed or byte_offset > file_stat.st_size:
                start_offset = 0
            else:
                start_offset = byte_offset

                if content_fingerprint is not None:
                    fingerprint_start = max(
                        0,
                        byte_offset - fingerprint_window,
                    )
                    log_file.seek(fingerprint_start)
                    previous_data = log_file.read(
                        byte_offset - fingerprint_start
                    )
                    actual_fingerprint = hashlib.sha256(
                        previous_data
                    ).hexdigest()

                    if actual_fingerprint != content_fingerprint:
                        start_offset = 0

            log_file.seek(start_offset)
            data = log_file.read()

            last_newline = data.rfind(b"\n")

            if last_newline == -1:
                complete_data = b""
                next_offset = start_offset
            else:
                complete_data = data[: last_newline + 1]
                next_offset = start_offset + last_newline + 1

            fingerprint_start = max(
                0,
                next_offset - fingerprint_window,
            )
            log_file.seek(fingerprint_start)
            fingerprint_data = log_file.read(
                next_offset - fingerprint_start
            )
            next_fingerprint = hashlib.sha256(
                fingerprint_data
            ).hexdigest()

        events = []
        collected_events = []
        position = start_offset

        for raw_line in complete_data.splitlines(keepends=True):
            line_start = position
            position += len(raw_line)

            line = raw_line.decode("utf-8", errors="replace")
            event = self._create_event(line)

            if event is None:
                continue

            unique_id = hashlib.sha256(
                (
                    f"{current_device}|"
                    f"{current_inode}|"
                    f"{line_start}"
                ).encode("utf-8")
            ).hexdigest()

            normalized_event = event.model_copy(
                update={"event_id": f"linux-auth-{unique_id}"}
            )
            events.append(normalized_event)
            collected_events.append(
                CollectedEvent.from_source(
                    security_event=normalized_event,
                    raw_payload=line,
                    raw_payload_format="syslog",
                    source_id=self.source_id,
                    source_record_id=(
                        f"{current_device}:{current_inode}:{line_start}"
                    ),
                )
            )

        return CollectedBatch(
            events=events,
            device_id=current_device,
            inode=current_inode,
            next_offset=next_offset,
            content_fingerprint=next_fingerprint,
            collected_events=collected_events,
        )
