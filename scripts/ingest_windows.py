#!/usr/bin/env python3

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.collectors.windows_jsonl import WindowsJSONLCollector
from engine.database.config import SessionLocal
from engine.database.repository import get_collector_checkpoint
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.windows_log_clearing import detect_windows_log_clearing
from engine.detectors.engine import DetectionEngine
from engine.ingestion import IngestionService
from engine.pipeline.processor import EventProcessor


DEFAULT_SOURCE = Path("/media/sf_PHYLON_WINDOWS_EVENTS")


def read_checkpoint(source_id):
    with SessionLocal() as session:
        checkpoint = get_collector_checkpoint(session, source_id)

        if checkpoint is None:
            return None

        return {
            "offset": checkpoint.byte_offset,
            "device_id": checkpoint.device_id,
            "inode": checkpoint.inode,
        }


def main():
    parser = argparse.ArgumentParser(
        description="Incrementally ingest Windows JSONL telemetry into PHYLON."
    )
    parser.add_argument(
        "--directory",
        type=Path,
        default=DEFAULT_SOURCE,
        help="Directory containing Security.jsonl and System.jsonl.",
    )
    args = parser.parse_args()

    files = [
        args.directory / "Security.jsonl",
        args.directory / "System.jsonl",
    ]

    missing = [path for path in files if not path.is_file()]
    if missing:
        for path in missing:
            print(f"ERROR: Missing source file: {path}")
        raise SystemExit(1)

    detection_engine = DetectionEngine(
        rules=[
            detect_brute_force,
            detect_windows_log_clearing,
        ]
    )
    processor = EventProcessor(detection_engine=detection_engine)

    print("PHYLON Windows Telemetry Ingestion")
    print("=" * 42)
    print(f"Source directory: {args.directory.resolve()}")
    print("Detection rules: PHY-AUTH-001, PHY-WIN-LOG-001")
    print()

    totals = {
        "events": 0,
        "detections": 0,
        "incidents": 0,
    }

    for path in files:
        collector = WindowsJSONLCollector(path)
        source_id = collector.source_id

        before = read_checkpoint(source_id)

        print(f"--- {path.name} ---")
        print(f"File size: {path.stat().st_size:,} bytes")
        print(
            "Previous checkpoint:",
            before["offset"] if before else "Not yet initialized",
        )

        service = IngestionService(
            collector=collector,
            processor=processor,
        )

        # An exception stops the run. The service advances the checkpoint
        # only after event processing succeeds.
        result = service.run_once()

        after = read_checkpoint(source_id)

        totals["events"] += result.events_processed
        totals["detections"] += len(result.detections)
        totals["incidents"] += len(result.incidents)

        print(f"Normalized events processed: {result.events_processed}")
        print(f"New detections: {len(result.detections)}")
        print(f"New incidents: {len(result.incidents)}")
        print(
            "New checkpoint:",
            after["offset"] if after else "NOT FOUND",
        )

        if after is None:
            raise RuntimeError(
                f"Checkpoint was not saved for {path.name}"
            )

        print("Status: SUCCESS")
        print()

    print("=" * 42)
    print("INGESTION SUMMARY")
    print(f"Events processed: {totals['events']}")
    print(f"New detections:   {totals['detections']}")
    print(f"New incidents:    {totals['incidents']}")
    print("Overall status:   SUCCESS")


if __name__ == "__main__":
    main()
