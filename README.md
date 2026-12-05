# PHYLON SIEM

PHYLON SIEM is a locally deployed security event processing and detection
platform built with Python, FastAPI, Pydantic, SQLAlchemy, and SQLite.

## Current Capabilities

- REST API for submitting event batches and retrieving detections and incidents.
- Detection engine with duplicate suppression and incident correlation.
- Linux SSH authentication collection from `/var/log/auth.log`.
- Linux sudo command, session, and denial event normalization.
- Linux systemd service lifecycle, service failure, reboot, and power-off
  event collection from the systemd journal.
- Incremental Linux file/journal collection and Windows JSONL file collection.
- Persistent collector checkpoints and raw-event persistence for collector-driven ingestion.

## Current Scope

Collector-driven ingestion is invoked through `IngestionService.run_once()`.
A built-in scheduler or continuous background worker is not yet implemented.

`PHY-AUTH-001` is registered by the default API detection engine.
The Windows ingestion script additionally registers `PHY-WIN-LOG-001`
for Windows event-log clearing activity. Sudo and systemd events are
normalized and processed, but dedicated production detection rules for
those event types remain future work.

Collector-driven ingestion persists raw source payloads, normalized event
records, detection-to-event associations, detections, and incidents.
For collected-event batches, checkpoint advancement is committed in the
same database transaction. API-submitted events use the processing path
and are not independently persisted as raw event records.

The current implementation is an early-stage local SIEM core, not a
production-hardened security monitoring deployment.

## Documentation

- [System architecture](docs/architecture.md)
- [Data flow](docs/data-flow.md)
- [Threat model](docs/threat-model.md)
- [Linux telemetry](docs/linux-telemetry.md)
- [Windows JSONL ingestion](scripts/ingest_windows.py)

## Run Tests

Activate the project virtual environment, then run:

```bash
pytest -q

```
