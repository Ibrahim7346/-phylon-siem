#!/usr/bin/env python3
"""Incrementally ingest Wazuh alerts into PHYLON Sentinel."""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engine.connectors import WazuhJSONLConnector
from engine.database.config import SessionLocal
from engine.database.repository import get_collector_checkpoint
from engine.detectors.engine import DetectionEngine
from engine.ingestion import IngestionService
from engine.pipeline.processor import EventProcessor


DEFAULT_ALERTS_FILE = Path("/var/ossec/logs/alerts/alerts.json")


def read_checkpoint(source_id):
    """Read the committed generic checkpoint for the Wazuh connector."""

    with SessionLocal() as session:
        checkpoint = get_collector_checkpoint(session, source_id)

        if checkpoint is None:
            return None

        return {
            "checkpoint_data": dict(checkpoint.checkpoint_data),
            "revision": checkpoint.revision,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Incrementally ingest Wazuh alerts into PHYLON Sentinel."
    )
    parser.add_argument(
        "--alerts-file",
        type=Path,
        default=DEFAULT_ALERTS_FILE,
        help="Path to Wazuh alerts.json.",
    )
    parser.add_argument(
        "--manager-name",
        help="Fallback Wazuh manager name when an alert omits manager metadata.",
    )

    args = parser.parse_args(argv)

    if not args.alerts_file.is_file():
        parser.error(f"Wazuh alerts file does not exist: {args.alerts_file}")

    if args.manager_name is not None and not args.manager_name.strip():
        parser.error("--manager-name cannot be empty")

    connector = WazuhJSONLConnector(
        args.alerts_file,
        manager_name=args.manager_name,
    )

    # Wazuh alerts already represent vendor-generated detections.
    # Preserve their original rule metadata without running unrelated
    # PHYLON detection rules against them.
    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[]),
    )

    source_id = connector.source_id
    before = read_checkpoint(source_id)

    previous_data = (
        before["checkpoint_data"]
        if before is not None
        else {}
    )

    print("PHYLON Wazuh Alert Ingestion")
    print("=" * 42)
    print(f"Alerts file: {args.alerts_file.resolve()}")
    print(f"Source ID: {source_id}")
    print(
        "Previous checkpoint:",
        previous_data.get("byte_offset", 0)
        if before is not None
        else "Not yet initialized",
    )
    print(
        "Previous checkpoint revision:",
        before["revision"] if before is not None else "Not yet initialized",
    )
    print("PHYLON detection rules: DISABLED for this source")
    print()

    service = IngestionService(
        collector=connector,
        processor=processor,
    )

    try:
        result = service.run_once()
    except Exception as exc:
        print("INGESTION FAILED")
        print(f"Error: {exc}")
        return 1

    after = read_checkpoint(source_id)

    if after is None:
        print("INGESTION FAILED")
        print("Error: Wazuh checkpoint was not saved.")
        return 1

    checkpoint_data = after["checkpoint_data"]

    print(f"Events processed: {result.events_processed}")
    print(f"New detections: {len(result.detections)}")
    print(f"New incidents: {len(result.incidents)}")
    print(f"New checkpoint: {checkpoint_data.get('byte_offset', 0):,} bytes")
    print(f"Checkpoint revision: {after['revision']}")
    print("Status: SUCCESS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
