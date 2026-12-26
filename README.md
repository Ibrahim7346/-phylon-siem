# PHYLON SIEM

**An independent, locally deployable security event processing and detection platform.**

PHYLON SIEM is the first security-monitoring component in the PHYLON platform roadmap. It is being developed as an independent SIEM core to collect, normalize, preserve, correlate, and investigate security telemetry.

Built with Python, FastAPI, Pydantic, SQLAlchemy, SQLite, React, and TypeScript, the project focuses on dependable event processing, evidence handling, access control, and a foundation for future integrations.

> **Project status:** Early-stage public development. PHYLON is not yet a production-hardened or continuously monitored SOC deployment. The implemented capabilities and limitations are documented below; planned roadmap items should not be mistaken for released functionality.

## Dashboard Preview

![PHYLON SIEM Security Operations Dashboard](docs/screenshots/dashboard.png)

*PHYLON SENTINEL — Security overview showing system health, incident
monitoring, and security detections.*


## Explore the project

| Resource | What you'll find |
|---|---|
| [Installation](docs/installation.md) | Requirements, local setup, first admin, and running Sentinel |
| [Architecture](docs/architecture.md) | Components, boundaries, and design decisions |
| [Data flow](docs/data-flow.md) | How telemetry moves through ingestion and processing |
| [Threat model](docs/threat-model.md) | Trust boundaries, threats, controls, and known limitations |
| [Linux telemetry](docs/linux-telemetry.md) | Supported Linux telemetry and collector behaviour |
| [Security policy](SECURITY.md) | How to report a suspected vulnerability responsibly |
| [Contributing](CONTRIBUTING.md) | Development expectations and validation guidance |

## Quick start

See the [installation guide](docs/installation.md) for the complete setup, database initialization, first administrator provisioning, and troubleshooting steps.

For a local Ubuntu/Debian development setup, the core sequence is:

```bash
git clone https://github.com/Ibrahim7346/-phylon-siem.git phylon-siem
cd phylon-siem
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, provision the first administrator after the API has initialized the database, then start the frontend with `cd frontend && npm ci && npm run dev -- --host 127.0.0.1`. Follow the installation guide for the exact order and login steps.

## Current capabilities

- Accepts security-event batches through a REST API.
- Collects and normalizes supported Linux authentication, sudo/PAM, and systemd journal activity.
- Imports exported Windows Security and System event records from JSONL files.
- Supports optional, one-way Wazuh alert-file ingestion through a generic connector contract.
- Persists collector-originated raw evidence and normalized event records.
- Uses incremental collector checkpoints and duplicate suppression.
- Runs registered detection rules and correlates related detections into incidents.
- Provides analyst authentication and role-based access control.
- Records security-sensitive operations in append-only audit records.
- Verifies stored raw-event payloads against their recorded SHA-256 hashes before relevant evidence retrieval.
- Includes manual database backup and restore utilities with integrity checks.

## Architecture at a glance

```text
Telemetry Sources
  Linux logs / systemd journal / Windows JSONL / optional Wazuh JSONL
                         |
                         v
                Collectors & Normalizers
                         |
                         v
                   Ingestion Service
                         |
                         v
                    Event Processor
                         |
              +----------+----------+
              |                     |
              v                     v
        Detection Engine      Evidence Storage
              |
              v
       Correlation Engine
              |
              v
          Incidents
              |
              v
        SQLite Persistence
              |
              v
          FastAPI REST API
              |
              v
       Analyst Interface
```

The API-submission path and collector-driven path share the processing engine, but their evidence-persistence behaviour differs: collector-driven ingestion stores raw and normalized source records, while API-submitted events are processed without independently creating raw-event records.

## Current detection coverage

| Rule | Purpose | Current status |
|---|---|---|
| `PHY-AUTH-001` | Repeated failed authentication activity | Registered in the default API detection engine |
| `PHY-WIN-LOG-001` | Supported Windows event-log clearing activity | Registered by the Windows JSONL ingestion script |

Sudo and systemd activity can be normalized and processed, but dedicated production detection rules for those event types remain future work.

## Security and evidence handling

PHYLON includes several defensive controls in the current implementation:

- Analyst sessions use opaque bearer tokens, with stored token hashes.
- Role-based access distinguishes administrative, analyst, and read-only permissions.
- HTTP event ingestion uses separate administrator-issued ingestion tokens with configurable expiry and revocation.
- Login and event-ingestion endpoints have process-local rolling-window rate limits.
- Security-sensitive operations generate append-only audit records.
- Raw collector evidence is stored with SHA-256 integrity metadata and checked before relevant retrieval.
- SQLite database files and their containing directories use restrictive local permissions.
- Manual backup and restore utilities verify database integrity.

These controls reduce specific risks but do not establish resistance to a privileged host compromise. In particular, a payload hash stored in the same database is not an independent tamper-proof anchor.

## Scope and known limitations

The following limitations are important when evaluating or testing PHYLON:

- Collector-driven ingestion is invoked explicitly through `IngestionService.run_once()`; a built-in scheduler or continuous background worker is not yet implemented.
- Detection and correlation capabilities are limited to the rules and correlation logic currently registered.
- Sudo and systemd events do not yet have dedicated production detection rules.
- The optional Wazuh adapter reads alert JSONL records only; it does not install or manage Wazuh, manage agents, access the Wazuh internal database, or provide continuous monitoring.
- The Wazuh manager and its alert file have not yet been deployed and validated in this environment.
- API-submitted events are not independently persisted as raw-event records.
- Automated backup scheduling, retention, encryption, and off-host backup storage are not yet implemented.
- Production deployment requires additional security review, deployment hardening, secure transport, and operational monitoring.

AI-assisted analysis and external assistant connectivity are planned, but are **not presented as supported features of this release**. Experimental provider code should not be interpreted as a working ChatGPT or Claude integration; an MCP-compatible bridge is not yet implemented.

## Technology

| Area | Technology |
|---|---|
| Core language | Python |
| API | FastAPI |
| Validation | Pydantic |
| Persistence | SQLAlchemy |
| Database | SQLite |
| Frontend | React, TypeScript, Vite |
| Testing | pytest |

## Repository layout

- `api/` — REST API and application services
- `engine/` — event processing, detection, correlation, collectors, and persistence
- `frontend/` — analyst-facing web interface
- `scripts/` — ingestion and database utility scripts
- `docs/` — architecture, data-flow, telemetry, and threat-model documentation
- `tests/` — automated test suite

## Run the tests

Create and activate the project's Python virtual environment, install the dependencies from `requirements.txt`, then run:

```bash
.venv/bin/python -m pytest -q
```

For frontend checks, run the package scripts from the `frontend/` directory using the package manager and lockfile committed with the project.

## PHYLON platform roadmap

PHYLON is planned as a broader security platform, developed in this order:

1. **Sentinel** — SIEM and security-event detection foundation.
2. **Shield** — anti-scam and user-protection capabilities.
3. **Watch** — monitoring and controlled security-research workflows.
4. **Mind** — longer-term collective AI research and analysis capabilities.

This repository contains the PHYLON SIEM foundation. The roadmap does not imply that later components are already implemented.

## License

See [LICENSE](LICENSE).
