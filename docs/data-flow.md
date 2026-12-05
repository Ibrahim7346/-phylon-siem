# PHYLON SIEM — Data Flow

## 1. Overview

This document describes how security event data moves through the current
PHYLON SIEM processing pipeline.

PHYLON supports two event-processing entry points:
- API-driven processing, where a client submits a batch of security events.
- Collector-driven ingestion, where a configured source collector obtains
  and normalizes security events before processing.

Both paths use the same EventProcessor, detection engine, correlation
engine, and persistence layer.

## 2. Data Flow Stages

### Stage 1: Event Submission

A client submits security events to:

`POST /api/v1/events`

The API accepts between 1 and 500 events per request.

### Stage 2: Request Validation

FastAPI validates the incoming request using the defined Pydantic schemas.

Invalid requests are rejected before they reach the event processing
pipeline.

### Stage 3: Detection Processing

The API passes validated events to the EventProcessor.

The EventProcessor invokes the DetectionEngine, which executes its
registered detection rules against the submitted batch.

The default API detection rule is:

**PHY-AUTH-001 — Repeated Failed Authentication**

It identifies repeated failed login attempts grouped by source IP address
and username.

### Stage 4: Duplicate Suppression

The detection engine uses fingerprints to identify and suppress duplicate
detections.

It maintains deduplication state to avoid repeatedly generating the same
detection.

### Stage 5: Detection Correlation

Generated detections are passed to the correlation engine.

The engine evaluates shared identity information, using either:
- A shared hostname, subject to identity-conflict checks.
- A shared source IP address and username.

At least two distinct detection rule IDs must be present within the
configured correlation window for an incident to be created.

Correlation can enrich a uniquely matching existing open or
investigating incident with newly generated detections. It does not
perform unrestricted historical detection searches or general
cross-batch detection correlation.

### Stage 6: Persistence

The API processing path saves generated detections and incidents
through the repository layer. It does not independently persist
submitted raw events.

The collector-driven path uses `EventProcessor.process_collected()`.
It persists raw source payloads, normalized event records, generated
detections, detection-to-event associations, and incidents.

For collected-event batches, these database operations and collector
checkpoint advancement occur within one transaction. If processing
fails, the transaction is rolled back and the detection engine's
deduplication state is restored.

The `events` table stores event records, while `detection_events`
associates detections with their related events.

### Stage 7: API Response

After successful processing, the API returns processing counts and the
generated detections and incidents.

Clients can also retrieve stored records through:

- `GET /api/v1/detections`
- `GET /api/v1/incidents`

Both retrieval endpoints support pagination.

## 3. Collector-Driven Ingestion Flow

Collector-driven ingestion obtains events from configured sources and
passes normalized events to the same processing pipeline used by the API.

Current collector sources include:
- SSH authentication records from `/var/log/auth.log`.
- Sudo and PAM privilege-activity records from `/var/log/auth.log`.
- systemd service lifecycle, service failure, and selected host power
  events from the systemd journal.
- Windows Security and System event records exported as `Security.jsonl`
  and `System.jsonl` files.

The collection flow is:

1. IngestionService invokes the configured collector through `run_once()`.
2. For incremental collectors, IngestionService loads the saved checkpoint.
3. The collector reads new source data and creates collected-event
   envelopes containing raw payloads and normalized event data.
4. IngestionService passes the envelopes to
   `EventProcessor.process_collected()`.
5. EventProcessor persists raw events, detections, event associations,
   and incidents within one database transaction.
6. The next file offset or journal cursor is committed in that transaction.
7. If processing fails, the transaction rolls back and the previous
   checkpoint remains available for collection to resume.

File collectors use file identity, byte offsets, and a bounded content
fingerprint. The systemd journal collector uses journald cursors. Its first
collection is bounded to the latest 5,000 entries by default.

The default API detection engine registers `PHY-AUTH-001` for
repeated failed authentication. The Windows ingestion script registers
`PHY-AUTH-001` for repeated failed authentication and
`PHY-WIN-LOG-001` for supported Windows event-log clearing activity. Sudo and systemd events enter the processing pipeline, but
dedicated production detection rules for those event types are not yet
implemented.

Collector-driven ingestion is invoked explicitly. It does not currently run
as an automatically scheduled or continuous background service.

### Collector-Driven Flow

        Linux Authentication Log / systemd Journal
    Windows Security.jsonl / System.jsonl
                    |
                    v
              Source Collector
                    |
                    v
                 Normalizer
                    |
                    v
         Collected-event Envelopes
                    |
                    v
             IngestionService
                    |
                    v
              EventProcessor
                    |
                    v
             DetectionEngine
                    |
                    v
            Correlation Engine
                    |
                    v
             Repository Layer
                    |
                    v
              SQLite Database
                    |
                    v
              Commit Collector Checkpoint
             with Event Transaction

## 4. Simplified Data Flow

    Client
       |
       v
    POST /api/v1/events
       |
       v
    Request Validation
       |
       v
    EventProcessor
       |
       v
    DetectionEngine
       |
       v
    Registered Detection Rules
       |
       v
    Duplicate Suppression
       |
       v
    Generated Detections
       |
       v
    Correlation Engine
       |
       v
    Generated Incidents
       |
       v
    Repository Layer
       |
       v
    SQLite Database
       |
       v
    API Response

## 5. Data Retrieval Flow

    Client
       |
       v
    FastAPI API
       |
       +-------------------+
       |                   |
       v                   v
    Detections          Incidents
    Endpoint            Endpoint
       |                   |
       +---------+---------+
                 |
                 v
          Repository Layer
                 |
                 v
          SQLite Database
                 |
                 v
            JSON Response

## 6. Current Data Flow Limitations

- API-submitted events are not independently persisted as raw
  event records; collector-driven ingestion does persist raw and
  normalized event records.
- Correlation can enrich matching active incidents but does not
  perform unrestricted historical detection searches.
- Detection rules evaluate submitted event batches rather than a continuous
  live event stream.
- Linux SSH, sudo, and selected systemd journal collectors and
  Windows JSONL ingestion are implemented; network-device and cloud
  collectors are not yet implemented.
- Collector-driven ingestion requires an explicit `run_once()` invocation;
  continuous monitoring and scheduling are not implemented.
- Dedicated production detection rules for sudo and systemd events are not
  yet implemented.
- The current API does not provide authentication or authorization.

These limitations describe the current implementation and may change as
the system develops.
