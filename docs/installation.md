# Installation and Local Development

This guide describes a local development setup for PHYLON SENTINEL on Linux. It is based on the repository's current Python API, SQLite database, and Vite frontend.

> **Project status:** PHYLON is early-stage software, not a production-hardened SIEM. Run it on a trusted development machine, keep it bound to loopback, and use only telemetry you are authorized to access.

## 1. Requirements

- Linux development environment (the commands below use Ubuntu/Debian syntax).
- Python 3.12.
- Node.js 20.19+ or 22.12+ (or a newer compatible release) and npm.
- Git.

Check your installed versions:

```bash
python3 --version
node --version
npm --version
git --version
```

## 2. Get the source

```bash
git clone https://github.com/Ibrahim7346/-phylon-siem.git phylon-siem
cd phylon-siem
```

If the repository has been renamed on GitHub, use the new clone URL shown on its GitHub page. The directory name created by `git clone` may differ; run the remaining commands from the repository root.

## 3. Set up the Python API

Create a virtual environment and install the pinned backend dependencies:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
```

The API uses a local SQLite database at `data/phylon.db`. The application creates the database directory, applies its schema updates, and restricts local database file permissions during startup. No separate database server is required.

## 4. Initialise the database

Start the API once so its application startup can create the database schema:

```bash
.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Wait until Uvicorn reports that the application has started. In another terminal, check the health endpoint:

```bash
curl http://127.0.0.1:8000/health
```

A successful response indicates that the API can reach its database. Stop the API with `Ctrl+C` before provisioning the first administrator.

## 5. Create the first administrator

From the repository root, run:

```bash
.venv/bin/python scripts/create_admin.py
```

Choose an administrator username and enter a strong password when prompted. Password input is hidden. The initial provisioning command refuses to create another administrator if one already exists.

Do not put credentials in source files, shell history, screenshots, or public issue reports.

## 6. Start the API and frontend

Open two terminals, both from the repository root.

**Terminal A — API**

```bash
.venv/bin/uvicorn api.main:app --host 127.0.0.1 --port 8000
```

**Terminal B — frontend**

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

Open the local Vite URL printed in Terminal B (normally `http://127.0.0.1:5173`). Sign in with the administrator credentials created in step 5.

The Vite development configuration proxies `/api` and `/health` requests to the API at `127.0.0.1:8000`. Keep both processes running while using the interface.

## 7. Run the tests

From the repository root:

```bash
.venv/bin/python -m pytest -q
```

For frontend production-build and lint checks:

```bash
cd frontend
npm ci
npm run build
npm run lint
```

## 8. Optional Linux telemetry ingestion

The Linux ingestion script reads supported authentication and sudo records and can collect selected systemd journal entries. Run it only on a Linux host where you are authorized to read those logs.

From the repository root:

```bash
.venv/bin/python scripts/ingest_linux.py --help
```

Review the available arguments and the [Linux telemetry guide](linux-telemetry.md) before running a collection. The script performs a single ingestion cycle; it is not a continuous scheduler.

## Configuration notes

- The default database is `data/phylon.db`; it is created locally and should not be committed.
- AI analysis is disabled by default. Optional provider configuration is documented in the source; do not add API keys to tracked files.
- The frontend development proxy expects the API on `127.0.0.1:8000`.
- The application is configured for local development. Do not expose the API or development server to the public internet without a separate security review and deployment-hardening work.
- The optional Wazuh adapter reads alert JSONL data; it does not install or operate a Wazuh manager or provide continuous Wazuh monitoring.

## Troubleshooting

**The health endpoint is unavailable**

Confirm the API process is running in Terminal A and that it started without import or database errors. Check that port 8000 is not already occupied.

**The frontend loads but API requests fail**

Confirm the API is reachable at `http://127.0.0.1:8000/health`. Restart the Vite development server after changing its proxy configuration.

**Login fails**

Confirm that the first administrator was provisioned against the same local database used by the API. The default database path is `data/phylon.db` relative to the repository root.

**Dependency installation fails**

Confirm the Python and Node.js versions, then retry the install commands from the repository root (backend) and `frontend/` (frontend).
