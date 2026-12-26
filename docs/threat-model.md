# PHYLON SIEM — Threat Model

## 1. Purpose

This document identifies the assets, trust boundaries, potential threats,
and security limitations of the current PHYLON SIEM implementation.

The threat model reflects the existing system, not planned capabilities.

## 2. System Scope

The current PHYLON implementation consists of:

- FastAPI REST API and Pydantic request validation.
- Python detection engine and event processing pipeline.
- Detection correlation engine.
- Linux SSH authentication and sudo log collectors.
- Linux systemd journal collector and event normalizers.
- Windows JSONL event-log ingestion.
- SQLAlchemy repository layer and SQLite database.
- Persistent file and journal collector checkpoints.

The system is currently designed for local deployment.

## 3. Security Assets

The primary assets requiring protection are:

| Asset | Security Importance |
|---|---|
| Incoming security events | May contain sensitive security information |
| Raw event payloads and normalized event records | Preserve source telemetry and normalized security information |
| Linux authentication logs | Contain login activity, usernames, source addresses, and privilege information |
| Windows JSONL event records | May contain account, logon, audit, and system activity |
| systemd journal | Contains service, host, and operational activity |
| Collector checkpoints | Control which source records are read next |
| Detection records | Contain evidence of suspicious activity |
| Incident records | Contain correlated security findings |
| SQLite database | Stores raw and normalized events, detections, incidents, event associations, and collector checkpoints |
| Detection engine state | Maintains duplicate-suppression information |
| Application configuration | Controls application and database behaviour |
| Source code | Contains detection logic and application implementation |

## 4. Trust Boundaries

### 4.1 API Boundary

Incoming requests cross the boundary between external clients and the
PHYLON API.

Requests must be treated as untrusted until validated.

### 4.2 Processing Boundary

Validated events enter the internal processing pipeline, where detection
rules and correlation logic evaluate the submitted data.

### 4.3 Persistence Boundary

The repository layer interacts with the SQLite database.

Database integrity and access to stored security records must be protected.

### 4.4 Host and Telemetry Source Boundary

The application and database depend on the security of the operating
system and host environment on which PHYLON runs.

Linux collectors consume authentication log files and the systemd
journal. The Windows JSONL collector consumes exported Windows event-log
files. These sources are controlled outside the PHYLON processing
pipeline and must be treated as external input.

The optional Wazuh adapter reads the manager's JSONL alert file. Wazuh
controls the source file and its contents; PHYLON must treat every record
as untrusted input even when it originates from a locally installed manager.
The adapter does not communicate with the Wazuh API or issue commands to agents.

### 4.5 Checkpoint Boundary

Collector checkpoints are stored in the PHYLON SQLite database. File
identity, byte offsets, content fingerprints, and journal cursors determine
where incremental collection resumes. Unauthorized modification of this
state could cause source records to be skipped or collected again.
Wazuh alert ingestion uses the same checkpoint mechanism and must protect
the source file and checkpoint state against unauthorized modification.

## 5. Threat Actors

Potential threat actors include:

- Unauthorized users attempting to access the API.
- Malicious clients submitting crafted event data.
- Attackers attempting to manipulate or disrupt detection processing.
- Users or processes with unauthorized access to the host or database.
- Attackers attempting to expose sensitive security information.

## 6. Threat Analysis

| Threat | Potential Impact | Current Protection / Status |
|---|---|---|
| Malformed event submissions | Processing errors or unexpected behaviour | Pydantic request validation |
| Oversized event batches | Resource exhaustion | Maximum batch size of 500 events |
| Unauthorized API access | Unauthorized retrieval, modification, or event submission | Analyst login, bearer sessions, and role-based authorization protect analyst and administrative routes; HTTP event ingestion requires a dedicated bearer token with a separate lifecycle and ingestion-only scope |
| Login guessing and credential stuffing | Account compromise or API resource exhaustion | In-memory rolling-window limits: 5 failed attempts per source-IP/username pair and 10 per source IP within 5 minutes; throttled requests receive HTTP 429 and Retry-After |
| API abuse or request flooding | Service degradation | Login throttling and dedicated process-local ingestion limits protect their respective endpoints; other API routes still require broader request controls and deployment-level protection |
| SQL injection | Unauthorized database access or modification | ORM queries reduce risk when safely parameterized; raw SQL and query construction still require review |
| Database compromise | Exposure or modification of raw telemetry, normalized events, detections, incidents, associations, and checkpoints | Database directories are restricted to mode 700 and database files to mode 600; protection still depends on host and privileged-user security |
| Detection manipulation | False or missed security findings | Detection logic and input validation require continued testing |
| Sensitive information exposure | Disclosure of security events or incident details | Analyst and administrative routes require authentication and role checks; event ingestion requires a dedicated ingestion token; security-sensitive operations are audited; host/database protections are still required |
| Application failure during processing | Incomplete processing or inconsistent state | Evidence-bearing batch persistence, event associations, detections, incidents, and checkpoint advancement are transactional; detection state is restored on failure. Legacy incremental collectors without collected-event evidence use separate processing and checkpoint transactions. |
| Log or journal tampering | Missing, altered, or misleading telemetry | Source integrity depends on host-level access controls; PHYLON does not independently verify source authenticity |
| Invalid or expired journal cursor | Journal collection may stop until the cursor problem is addressed | Collection raises an error; automatic cursor recovery is not implemented |
| Journal retention or bounded initial collection | Older events may not be collected | Initial journal collection is limited to the latest 5,000 entries by default; journal retention is controlled by the host |
| Checkpoint modification | Records may be skipped or reprocessed | Checkpoints are stored in SQLite; restrictive database directory and file permissions reduce access by other local users, but privileged host access remains a risk |
| Configuration or secret exposure | Unauthorized access to protected services | Environment files are excluded by Git ignore rules and database files are locally restricted; centralized secret management and deployment-specific secret review remain necessary |

## 7. Existing Security Measures

The current implementation includes:

- Analyst authentication using password verification and opaque bearer
  sessions; stored session tokens are represented by SHA-256 hashes.
- Role-based authorization for analyst and administrative routes.
- Password-change handling that revokes the user's active sessions.
- Dummy password verification for unknown usernames to reduce timing-based
  username enumeration.
- In-memory login throttling by source IP and IP/username pair, with
  temporary HTTP 429 responses and Retry-After headers.
- Dedicated HTTP event-ingestion bearer tokens, separate from analyst
  sessions, with administrator-only creation, listing, and revocation.
- Ingestion tokens are stored as SHA-256 hashes and have configurable
  expiry; tokens issued by an administrator are revoked when that account
  is disabled or demoted.
- Process-local ingestion rate limits by token and source IP, with HTTP 429
  responses and Retry-After headers.
- Pydantic validation of incoming API requests.
- A maximum event batch size of 500.
- SQLAlchemy-based database operations.
- SQLite foreign-key enforcement.
- Transactional persistence of collected raw and normalized events,
  detections, event associations, incidents, and checkpoints for
  evidence-bearing collector batches.
- Detection-engine state restoration when processing fails.
- Optimistic concurrency checks when updating collector checkpoints.
- Legacy incremental collectors without collected-event evidence retain
  a compatibility path; their event processing and checkpoint advancement
  are not committed atomically.
- Generic error responses for API processing failures.
- Append-only security audit records for successful security-sensitive operations, including authentication and administrative changes; ordinary application operations cannot update or delete these records through the database triggers.
- SHA-256 verification of persisted raw-event payloads before evidence is returned by relevant API endpoints. The hash is stored in the same database and is not an independent tamper-proof anchor.
- Restrictive SQLite directory and database-file permissions (0700 and 0600 respectively).
- Manual SQLite online backups with integrity verification, private file permissions, and no-overwrite behaviour.
- Separate-destination database restoration with integrity and foreign-key verification; a recovery drill has been completed.
- Git ignore rules for environment files and generated database files.
- Wazuh JSONL alert normalization, incremental collection, deterministic
  source-record identity, duplicate suppression, and raw-payload hashing.
- A dedicated Wazuh ingestion runner that disables unrelated PHYLON detection
  rules for vendor-generated Wazuh alerts by default.

These measures provide a foundation but do not make the application
production-ready.

## 8. Known Security Gaps

The following protections are not currently implemented or have not yet
been verified:

- Least-privilege Wazuh alert-file access has not yet been configured or
  verified; the Wazuh manager is not yet installed in this environment.
- The Wazuh adapter currently performs one ingestion pass when invoked;
  continuous scheduling and monitoring of collector health are not implemented.
- Rate limiting for API routes other than analyst login and event
  ingestion.
- Shared rate-limit storage for multi-worker or distributed deployments.
  The ingestion limiter is process-local, uses a thread lock for
  synchronization within each process, and resets on application restart.
  Each worker maintains independent counters.
- Ingestion IP limits use the ASGI request client address and do not trust
  arbitrary forwarded headers. Behind a reverse proxy, multiple clients may
  appear to share the proxy address unless trusted-proxy handling is
  explicitly configured and restricted to known proxies.
- TLS configuration for remote access.
- Automated backup scheduling, backup retention, and routine recovery drills.
- Encrypted backups and off-host or independently protected backup storage.
- Database encryption at rest.
- Centralized secret management.
- Security monitoring of the PHYLON host itself.
- Independent verification of Linux log and journal integrity.
- Automatic recovery from expired or invalid journal cursors.
- Protection of collector checkpoint state beyond host and database-file
  access controls.
- Formal penetration testing and security review.

## 9. Recommended Security Priorities

Before considering remote or production deployment, PHYLON should
prioritize:

1. Extend rate limiting to other sensitive API routes and use shared,
   atomic storage for multi-worker deployments.
2. Implement automated backup scheduling, retention, encrypted off-host
   copies, and recurring recovery drills.
3. Review centralized secret management and database encryption options.
4. Test input validation and detection logic against malicious inputs.
5. Configure trusted-proxy handling and secure transport before enabling
   remote API access.
6. Conduct an independent security review before production deployment.

## 10. Scope and Disclaimer

This threat model is an initial assessment of the current PHYLON SIEM core.

It is not a formal security audit or penetration-test report.

Threats, mitigations, and security requirements should be reviewed as new
components, integrations, collectors, and deployment options are added.
