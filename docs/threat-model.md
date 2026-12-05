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

### 4.5 Checkpoint Boundary

Collector checkpoints are stored in the PHYLON SQLite database. File
identity, byte offsets, content fingerprints, and journal cursors determine
where incremental collection resumes. Unauthorized modification of this
state could cause source records to be skipped or collected again.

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
| Unauthorized API access | Unauthorized retrieval or modification of analyst-accessible records | Analyst login, bearer sessions, and role-based authorization protect analyst and administrative routes; event ingestion remains a separate public endpoint and needs collector authentication before untrusted remote exposure |
| Login guessing and credential stuffing | Account compromise or API resource exhaustion | In-memory rolling-window limits: 5 failed attempts per source-IP/username pair and 10 per source IP within 5 minutes; throttled requests receive HTTP 429 and Retry-After |
| API abuse or request flooding | Service degradation | Login throttling does not rate-limit all API routes or event ingestion; broader request controls remain necessary |
| SQL injection | Unauthorized database access or modification | ORM queries reduce risk when safely parameterized; raw SQL and query construction still require review |
| Database compromise | Exposure or modification of raw telemetry, normalized events, detections, incidents, associations, and checkpoints | Host-level database protection is required |
| Detection manipulation | False or missed security findings | Detection logic and input validation require continued testing |
| Sensitive information exposure | Disclosure of security events or incident details | Analyst and administrative routes require authentication and role checks; event ingestion remains public, and host/database protections are still required |
| Application failure during processing | Incomplete processing or inconsistent state | Collected-event persistence, event associations, detections, incidents, and checkpoint advancement are transactional; detection state is restored on failure |
| Log or journal tampering | Missing, altered, or misleading telemetry | Source integrity depends on host-level access controls; PHYLON does not independently verify source authenticity |
| Invalid or expired journal cursor | Journal collection may stop until the cursor problem is addressed | Collection raises an error; automatic cursor recovery is not implemented |
| Journal retention or bounded initial collection | Older events may not be collected | Initial journal collection is limited to the latest 5,000 entries by default; journal retention is controlled by the host |
| Checkpoint modification | Records may be skipped or reprocessed | Checkpoints are stored in SQLite; protection depends on host and database-file access controls |
| Configuration or secret exposure | Unauthorized access to protected services | An environment configuration template exists; secret handling requires review |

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
- Pydantic validation of incoming API requests.
- A maximum event batch size of 500.
- SQLAlchemy-based database operations.
- SQLite foreign-key enforcement.
- Transactional persistence of collected raw and normalized events,
  detections, event associations, incidents, and collector checkpoints.
- Detection-engine state restoration when processing fails.
- Optimistic concurrency checks when updating collector checkpoints.
- Legacy collector fallback checkpoints are saved separately from event
  processing.
- Generic error responses for API processing failures.
- Git ignore rules for environment files and generated database files.

These measures provide a foundation but do not make the application
production-ready.

## 8. Known Security Gaps

The following protections are not currently implemented or have not yet
been verified:

- Authentication for event ingestion and dedicated collector credentials.
- Rate limiting for routes other than analyst login, including event ingestion.
- Shared, atomic rate-limit storage for multi-worker or distributed
  deployments; the current in-memory limiter is process-local, resets on
  restart, and concurrent requests may pass the check before failures are
  recorded.
- TLS configuration for remote access.
- Audit logging for administrative actions.
- Database encryption at rest.
- Automated backup and recovery procedures.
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

1. Add authentication for event ingestion and dedicated collector credentials.
2. Extend rate limiting to other sensitive API routes and use shared,
   atomic storage for multi-worker deployments.
3. Secure database files and application configuration.
4. Add audit logging for sensitive operations.
5. Establish backup and recovery procedures.
6. Test input validation and detection logic against malicious inputs.
7. Configure trusted-proxy handling and secure transport before enabling
   remote API access.
8. Conduct a security review before production deployment.

## 10. Scope and Disclaimer

This threat model is an initial assessment of the current PHYLON SIEM core.

It is not a formal security audit or penetration-test report.

Threats, mitigations, and security requirements should be reviewed as new
components, integrations, collectors, and deployment options are added.
