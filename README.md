# PHYLON SIEM

PHYLON SIEM is a locally deployed security event processing and detection
platform built with Python, FastAPI, Pydantic, SQLAlchemy, and SQLite.

## Dashboard Preview

![PHYLON SIEM Security Operations Dashboard](docs/screenshots/dashboard.png)

*PHYLON SENTINEL — Security overview showing system health, incident
monitoring, and security detections.*

## Current Capabilities

- REST API for submitting event batches and retrieving detections and incidents.
- Detection engine with duplicate suppression and incident correlation.
- Linux SSH authentication collection from `/var/log/auth.log`.
- Linux sudo command, session, and denial event normalization.
- Linux systemd service lifecycle, service failure, reboot, and power-off
  event collection from the systemd journal.
- Incremental Linux file/journal collection and Windows JSONL file collection.
- Optional Wazuh JSONL alert ingestion with incremental checkpoints, normalization, and raw-event evidence preservation.
- Persistent collector checkpoints and raw-event persistence for collector-driven ingestion.
- Analyst authentication, role-based access control, and security audit records.
- SHA-256 verification of stored raw-event evidence before API retrieval.
- Restricted SQLite database permissions and verified manual backup/restore utilities.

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
same database transaction. This applies to built-in evidence-bearing
collectors and external connectors using the ConnectorBatch contract.
Legacy incremental collectors that return normalized events without
collected-event evidence retain a compatibility path in which checkpoint
advancement occurs separately from event processing. API-submitted events
use the processing path and are not independently persisted as raw event
records.

The API uses analyst authentication and role-based access control for
analyst and administrative operations. HTTP event ingestion requires a
dedicated bearer token created by an administrator. Ingestion tokens are
stored as SHA-256 hashes, have configurable lifetimes of 1–365 days
(90 days by default), and can be independently revoked. Active tokens
issued by an administrator are revoked when that account is disabled
or loses its administrator role.

HTTP event ingestion has process-local rolling-window limits of 60 requests
and 3,000 events per minute per token, plus 120 requests and 6,000 events
per minute per source IP. The source IP is taken from the ASGI request's
client address; arbitrary forwarded headers are not trusted. Behind a reverse
proxy, requests may therefore share the proxy's address unless trusted-proxy
handling is deliberately configured at deployment. These limits are enforced
within each application process; counters reset on restart and are not shared
across multiple workers. They do not replace deployment-level controls or
secure transport.

Security-sensitive operations generate append-only audit records. Raw-event
payloads are checked against stored SHA-256 hashes before evidence is
returned through relevant API endpoints. This detects payload changes when
the stored hash remains unchanged; it does not protect against an attacker
who can modify both the payload and its hash.

SQLite database files and their containing directories receive restrictive
local permissions. Manual backup and restore utilities create private
database copies and verify SQLite integrity; a separate-destination
recovery drill has been completed successfully. Automated scheduling,
retention, encryption, and off-host backup storage are not yet implemented.

### AI Integration — Coming Soon

AI-powered incident investigation and external assistant integrations are
planned for a future PHYLON release.

Experimental AI provider implementations exist in the development codebase,
but AI integration is not being presented as a supported feature of this
initial public release.

Planned work includes improved AI-assisted incident analysis and an
MCP-compatible integration that could allow external assistants such as
ChatGPT and Claude to interact with PHYLON through a controlled interface.

The MCP bridge is not implemented yet. No working ChatGPT or Claude
connection is currently provided.

### Wazuh Alert Integration

PHYLON includes an optional, one-way Wazuh alert-file integration. The adapter
reads complete JSONL records from Wazuh's `alerts.json`, normalizes them,
preserves the original JSONL payload, and sends them through PHYLON's
collector-driven processing pipeline.

The integration uses PHYLON's generic external connector contract and
versioned JSON checkpoint state. It supports incremental file collection,
file-identity and content-fingerprint checks, deterministic event identity,
and duplicate suppression. Event evidence and checkpoint advancement are
committed atomically, with checkpoint revisions protecting against stale
concurrent collection runs. Wazuh alert rule metadata is retained. The dedicated
`scripts/ingest_wazuh.py` runner does not execute PHYLON detection rules against
Wazuh alerts by default, because those alerts already represent vendor-generated detections.

Example invocation after Wazuh is installed and its alert file is readable by
the PHYLON operating-system user:

```bash
.venv/bin/python scripts/ingest_wazuh.py \
  --alerts-file /var/ossec/logs/alerts/alerts.json
```

An optional `--manager-name` argument supplies a fallback manager identity
when an alert omits manager metadata.

This adapter does not install or configure Wazuh, manage Wazuh agents,
read the Wazuh internal database, or provide continuous background execution.
The Wazuh manager and its alert file have not yet been deployed or validated
in this environment. File access must be granted using a least-privilege
read-only arrangement; the PHYLON runner should not be run as root.

The current implementation is an early-stage local SIEM core, not a
production-hardened security monitoring deployment.

## Documentation

- [System architecture](docs/architecture.md)
- [Data flow](docs/data-flow.md)
- [Threat model](docs/threat-model.md)
- [Linux telemetry](docs/linux-telemetry.md)
- [Windows JSONL ingestion](scripts/ingest_windows.py)
- [Wazuh alert ingestion](scripts/ingest_wazuh.py)
- [Database backup utility](scripts/backup_database.py)
- [Database restore utility](scripts/restore_database.py)

## Run Tests

Activate the project virtual environment, then run:

```bash
pytest -q

```
