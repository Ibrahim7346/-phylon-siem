# PHYLON SIEM — System Architecture

## 1. Overview

PHYLON SIEM is a locally deployed security event processing and detection
platform. Its current architecture uses a Python-based detection engine,
event processing pipeline, correlation engine, SQLAlchemy persistence layer,
SQLite database, and FastAPI interface.

The system is designed with modular components so detection rules,
processing logic, persistence, and API functionality can evolve independently.

## 2. Architecture Components

### 2.1 Event Models

The event model defines the structure of incoming security events.

Events are validated using Pydantic models before they enter the processing
pipeline. The API currently accepts batches containing between 1 and 500 events.

### 2.2 Event Collectors and Normalizers

PHYLON includes a collector-based ingestion interface for obtaining
security events from external data sources.

The current implementation includes Linux telemetry collectors and
a Windows JSONL collector.

**Windows JSONL Collector**
- Reads newline-delimited JSON event records from exported Windows event logs.
- Supports `Security.jsonl` and `System.jsonl` input files.
- Supports incremental file collection using file identity, byte offsets,
  and a bounded SHA-256 content fingerprint.
- Preserves supported source records as raw JSONL payloads alongside
  normalized events.
- Uses source-record identity based on file identity and byte offset.

The Linux implementation includes three collector integrations:

**Linux Authentication Log Collector**
- Reads a configured authentication log, defaulting to `/var/log/auth.log`.
- Extracts supported SSH authentication events, including failed and
  successful logins and invalid-user attempts.
- Supports full and incremental file collection.
- Uses file identity, byte offsets, and a bounded SHA-256 content fingerprint
  to validate incremental checkpoints.

**Linux Sudo Log Collector**
- Reads supported sudo and PAM privilege-activity records from the
  authentication log.
- Normalizes sudo commands, session activity, access denials, and
  authentication failures.
- Maintains a checkpoint independent of the SSH collector, even when both
  read the same file.
- Supports full and incremental file collection.

**Linux systemd Journal Collector**
- Reads structured JSON entries from `journalctl`.
- Normalizes recognized service lifecycle events, service failures, and
  selected host reboot and power-off events.
- Uses journald cursors for incremental collection.
- Limits the initial collection to the most recent 5,000 journal entries
  by default.

The Windows JSONL normalizer converts supported Windows event
records into canonical `SecurityEvent` objects. Unsupported records are
skipped. Malformed complete JSON records and invalid UTF-8 input cause
collection to fail without advancing the checkpoint.

The Linux normalizers convert supported source records into canonical
`SecurityEvent` objects. The authentication and sudo normalizers support
traditional syslog timestamps when supplied with a year and timezone, as
well as supported ISO 8601 timestamps. The systemd normalizer uses the
structured journal timestamp and metadata.

Collectors obtain source data, while normalizers convert supported records
into PHYLON's common event model.

### 2.3 Ingestion Service

The `IngestionService` coordinates event collection and processing.

Its responsibilities include:
- Calling a configured collector.
- Loading the collector's saved checkpoint when incremental collection
  is supported.
- Receiving collected-event envelopes containing source identity,
  source-record identity, raw payload, and normalized event data.
- Passing collected-event batches to `EventProcessor.process_collected()`.
- Persisting raw and normalized event records, detections, event
  associations, and incidents.
- Advancing the collector checkpoint within the collected-event
  processing transaction.

The legacy processing path remains available for collectors that return
only canonical `SecurityEvent` objects. That fallback uses the regular
`EventProcessor.process()` path and saves its checkpoint separately.

File-based incremental collectors use file identity, byte offset, and
content-fingerprint checkpoints. Journal-based collectors use journald
cursors. The ingestion service uses optimistic concurrency when updating
collector checkpoints; stale checkpoint updates raise a conflict error.

Collectors without incremental support can still use the one-time
`collect()` interface.

The service exposes `run_once()` for one collection and processing cycle.
It does not start a scheduler, background worker, or continuous monitoring
process.

### 2.4 Detection Engine

The detection engine executes registered detection rules against incoming
event batches.

Its responsibilities include:
- Executing registered detection rules.
- Collecting generated detections.
- Suppressing duplicate detections using evidence-based fingerprints.
- Maintaining deduplication state.

The default API detection engine registers:

**PHY-AUTH-001 — Repeated Failed Authentication**

This rule identifies repeated failed authentication attempts grouped by
source IP address and username.

Default threshold: 5 failed attempts.
Detection window: 300 seconds.
Default severity: HIGH.

The initial implementation generates at most one detection per
source-IP/username pair per input batch.

The Windows JSONL ingestion script registers both
`PHY-AUTH-001` and `PHY-WIN-LOG-001`.

**PHY-WIN-LOG-001 — Windows Event Log Cleared**

This rule detects supported Windows security-category events representing
event-log clearing activity. It groups evidence by source host and event
action, generating at most one detection per host/action pair per batch.
The detection severity is HIGH.

### 2.5 Event Processing Pipeline

The EventProcessor coordinates detection, correlation, and persistence.

Its responsibilities include:
- Taking a snapshot of detection-engine deduplication state.
- Executing detection rules.
- Persisting generated detections.
- Correlating detections into incidents.
- Persisting generated incidents.
- Restoring deduplication state if processing fails.

Detection and incident writes for a batch are committed within one
database transaction.

Correlation can enrich a uniquely matching existing open or
investigating incident with newly generated detections. It does not
perform unrestricted historical detection searches or general
cross-batch detection correlation.

### 2.6 Correlation Engine

The correlation engine groups detections using shared identity information.

Current correlation methods:

**Host-based correlation**
- Groups detections sharing a hostname.
- Rejects candidate groups with conflicting known source IP addresses
  or usernames.

**Account-based correlation**
- Groups detections sharing both source IP address and username.

An incident requires at least two distinct detection rule IDs within
the configured correlation window.

The default correlation window is 600 seconds.

Incident severity is determined by the highest severity among the
correlated detections.

### 2.7 Database and Persistence

PHYLON currently uses SQLite with SQLAlchemy.

The default database location is:

`data/phylon.db`

The database stores raw and normalized event records, detections,
incidents, detection-to-event associations, incident-to-detection
associations, and collector checkpoints. SQLite foreign-key enforcement
is enabled.

Collected-event records retain source identity, source-record identity,
raw payload, normalized event data, content hash, and schema version.

The repository layer provides persistence and retrieval operations,
including pagination and filtering for detections and incidents.

### 2.8 API Layer

PHYLON exposes a REST API using FastAPI.

Current endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Checks database connectivity |
| POST | `/api/v1/events` | Accepts and processes event batches |
| GET | `/api/v1/detections` | Retrieves detections |
| GET | `/api/v1/incidents` | Retrieves incidents |

Detection and incident retrieval support pagination. Severity filtering
is available for both, while incident retrieval also supports status filtering.

## 3. Processing Architecture

PHYLON currently supports two ways of supplying events to the processing
pipeline.

### 3.1 API-Driven Processing

1. A client submits a batch of security events.
2. FastAPI validates the request.
3. EventProcessor passes the events to DetectionEngine.
4. Registered detection rules evaluate the batch.
5. Duplicate detection fingerprints are suppressed.
6. Generated detections are passed to the correlation engine.
7. Correlated detections produce incidents.
8. Detections and incidents are persisted in one transaction.
9. The API returns processing results.

The API uses `EventProcessor.process()`. This path persists detections
and incidents but does not independently create raw event records.

### 3.2 Collector-Driven Ingestion

1. IngestionService invokes a configured event collector.
2. The collector reads source data, such as Linux authentication logs,
   the systemd journal, or Windows JSONL event-log exports.
3. The normalizer converts supported records into canonical events
   while retaining their source envelopes and raw payloads.
4. IngestionService passes collected-event envelopes to
   `EventProcessor.process_collected()`.
5. Raw events, detections, event associations, and incidents are
   persisted in the database transaction.
6. The next collector checkpoint is committed within that transaction.
   A failed transaction does not advance the checkpoint.

The legacy collector fallback, which supplies only `SecurityEvent`
objects, uses `EventProcessor.process()` and saves its checkpoint
separately.

Both paths use the EventProcessor and detection engine, but their
persistence behaviour differs. The API path does not independently
persist raw event records. The collected-event path persists raw and
normalized events and their detection associations.

The default API engine registers `PHY-AUTH-001`. The Windows ingestion
script additionally registers `PHY-WIN-LOG-001`.

Collector-driven ingestion is currently invoked explicitly through
`run_once()`; it is not automatically started by the REST API.

## 4. Technology Stack

| Layer | Technology |
|---|---|
| Core language | Python |
| API framework | FastAPI |
| Data validation | Pydantic |
| Database | SQLite |
| ORM | SQLAlchemy |
| Testing | pytest |
| API testing | FastAPI TestClient |

## 5. Current Scope and Limitations

The current implementation is an early-stage, locally deployed SIEM core.

The following capabilities are not yet implemented:
- Unrestricted historical detection searches and general
  cross-batch detection correlation.
- A graphical analyst dashboard.
- AI-assisted investigation.
- Automated incident response.
- Wazuh integration.
- Distributed or multi-node deployment.
- Production-grade authentication and authorization.

These are potential future development areas, not current system capabilities.
