#!/usr/bin/env python3

import argparse
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.collectors.linux_auth import LinuxAuthLogCollector
from engine.collectors.linux_sudo import LinuxSudoLogCollector
from engine.collectors.linux_systemd import LinuxSystemdJournalCollector
from engine.database.config import SessionLocal
from engine.database.repository import get_collector_checkpoint
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.detectors.sudo_authentication import (
    detect_sudo_authentication_failures,
)
from engine.ingestion import IngestionService
from engine.pipeline.processor import EventProcessor


DEFAULT_AUTH_LOG = Path("/var/log/auth.log")


def read_checkpoint(source_id):
    """Read the committed checkpoint for one collector."""

    with SessionLocal() as session:
        checkpoint = get_collector_checkpoint(session, source_id)

        if checkpoint is None:
            return None

        return {
            "offset": checkpoint.byte_offset,
            "device_id": checkpoint.device_id,
            "inode": checkpoint.inode,
            "journal_cursor": checkpoint.journal_cursor,
        }


def checkpoint_position(checkpoint, *, journal=False):
    if checkpoint is None:
        return "Not yet initialized"

    if journal:
        return checkpoint["journal_cursor"] or "No cursor"

    return checkpoint["offset"]


def run_source(label, collector, processor, *, journal=False):
    """Run one source and verify that its checkpoint was persisted."""

    source_id = collector.source_id
    before = read_checkpoint(source_id)

    print(f"--- {label} ---")
    print(f"Source ID: {source_id}")
    print(
        "Previous checkpoint:",
        checkpoint_position(before, journal=journal),
    )

    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    result = service.run_once()
    after = read_checkpoint(source_id)

    if after is None:
        raise RuntimeError(
            f"Checkpoint was not saved for source {source_id}"
        )

    print(f"Events processed: {result.events_processed}")
    print(f"New detections: {len(result.detections)}")
    print(f"New incidents: {len(result.incidents)}")
    print(
        "New checkpoint:",
        checkpoint_position(after, journal=journal),
    )
    print("Status: SUCCESS")
    print()

    return {
        "events": result.events_processed,
        "detections": len(result.detections),
        "incidents": len(result.incidents),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Incrementally ingest Linux telemetry into PHYLON SIEM."
    )
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now().year,
        help="Year used to interpret traditional syslog timestamps.",
    )
    parser.add_argument(
        "--timezone",
        default="Africa/Lagos",
        help="IANA timezone for traditional syslog timestamps.",
    )
    parser.add_argument(
        "--auth-log",
        type=Path,
        default=DEFAULT_AUTH_LOG,
        help="Linux authentication log used by the SSH collector.",
    )
    parser.add_argument(
        "--sudo-log",
        type=Path,
        default=DEFAULT_AUTH_LOG,
        help="Log file used by the sudo collector.",
    )
    parser.add_argument(
        "--skip-systemd",
        action="store_true",
        help="Skip systemd journal collection.",
    )
    parser.add_argument(
        "--journalctl",
        default="/usr/bin/journalctl",
        help="Path to the journalctl executable.",
    )
    parser.add_argument(
        "--initial-journal-limit",
        type=int,
        default=5000,
        help="Maximum journal entries read on the first run.",
    )

    args = parser.parse_args(argv)

    if args.year < 1970 or args.year > 9999:
        parser.error("--year must be between 1970 and 9999")

    try:
        log_timezone = ZoneInfo(args.timezone)
    except ZoneInfoNotFoundError:
        parser.error(f"Unknown IANA timezone: {args.timezone}")

    if args.initial_journal_limit < 1:
        parser.error("--initial-journal-limit must be at least 1")

    detection_engine = DetectionEngine(
        rules=[
            detect_brute_force,
            detect_sudo_authentication_failures,
        ]
    )
    processor = EventProcessor(detection_engine=detection_engine)

    collectors = [
        (
            "SSH authentication",
            LinuxAuthLogCollector(
                args.auth_log,
                year=args.year,
                log_timezone=log_timezone,
            ),
            False,
        ),
        (
            "Sudo activity",
            LinuxSudoLogCollector(
                args.sudo_log,
                year=args.year,
                log_timezone=log_timezone,
            ),
            False,
        ),
    ]

    if not args.skip_systemd:
        collectors.append(
            (
                "systemd journal",
                LinuxSystemdJournalCollector(
                    args.journalctl,
                    initial_entry_limit=args.initial_journal_limit,
                ),
                True,
            )
        )

    print("PHYLON Linux Telemetry Ingestion")
    print("=" * 42)
    print(f"Year: {args.year}")
    print(f"Timezone: {args.timezone}")
    print(f"Detection rules: PHY-AUTH-001, PHY-LINUX-SUDO-001")
    print(
        "systemd collection:",
        "DISABLED" if args.skip_systemd else "ENABLED",
    )
    print()

    totals = {
        "events": 0,
        "detections": 0,
        "incidents": 0,
    }
    failures = []

    for label, collector, is_journal in collectors:
        try:
            result = run_source(
                label,
                collector,
                processor,
                journal=is_journal,
            )
            for key in totals:
                totals[key] += result[key]
        except Exception as exc:
            failures.append((label, exc))
            print(f"--- {label} ---")
            print(f"Status: FAILED")
            print(f"Error: {exc}")
            print()

    print("=" * 42)
    print("INGESTION SUMMARY")
    print(f"Events processed: {totals['events']}")
    print(f"New detections:   {totals['detections']}")
    print(f"New incidents:    {totals['incidents']}")

    if failures:
        print(f"Failed sources:   {len(failures)}")
        for label, exc in failures:
            print(f"  - {label}: {exc}")
        print("Overall status:   FAILED")
        return 1

    print("Overall status:   SUCCESS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
