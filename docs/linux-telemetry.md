# PHYLON SIEM — Linux Telemetry

## 1. Scope

This document describes the Linux telemetry currently supported by PHYLON:
SSH authentication, sudo activity, and selected systemd service and host
power events. Windows JSONL ingestion is implemented separately and is
outside the scope of this Linux-specific document.

Collection is performed when `IngestionService.run_once()` is invoked.
PHYLON does not yet include a continuous monitoring agent or scheduler.

## 2. Supported Sources

### 2.1 SSH Authentication

Collector: `LinuxAuthLogCollector`<br>
Normalizer: `parse_linux_auth_line`<br>
Default source: `/var/log/auth.log`

Supported records include:
- Failed SSH authentication.
- Successful SSH authentication.
- Invalid-user authentication attempts.

Traditional syslog timestamps require an explicit year and timezone.
Supported ISO 8601 timestamps are also accepted.

### 2.2 Sudo and Privilege Activity

Collector: `LinuxSudoLogCollector`<br>
Normalizer: `parse_linux_sudo_line`<br>
Default source: `/var/log/auth.log`

Supported actions:
- `sudo_command`
- `sudo_session_opened`
- `sudo_session_closed`
- `sudo_access_denied`
- `sudo_authentication_failed`

The sudo collector has a separate checkpoint identity from the SSH
collector, even though both can read the same authentication log.

### 2.3 systemd Service and Host Power Activity

Collector: `LinuxSystemdJournalCollector`<br>
Normalizer: `parse_linux_systemd_entry`<br>
Source command: `journalctl --output=json`

Supported service actions:
- `service_starting`
- `service_started`
- `service_stopping`
- `service_stopped`
- `service_failed`

Supported host power actions:
- `host_reboot_scheduled`
- `host_rebooting`
- `host_poweroff_scheduled`
- `host_powering_off`

The normalizer relies on recognized systemd journal message IDs and
`systemd-logind` metadata. Unrecognized records are ignored rather than
converted into generic service events.

## 3. Incremental Collection and Checkpoints

The SSH and sudo collectors read complete lines from their configured file.
Their checkpoints include file device, inode, byte offset, and a SHA-256
fingerprint of a bounded 4 KB window preceding the saved offset.

A changed file identity, invalid offset, or fingerprint mismatch causes
collection to restart from the beginning of the current file. This bounded
fingerprint does not guarantee detection of every possible historical rewrite.

The systemd collector reads a bounded tail of the latest 5,000 journal
entries by default on its first run. It then uses the saved journald cursor
to request newer entries.

Its checkpoint source identity is based on the machine ID when available,
with hostname as a fallback.

All collector checkpoints are stored in the `collector_checkpoints` table.
For collected-event batches, IngestionService advances the checkpoint within
the same database transaction used to persist events, detections, associations,
and incidents. A failed transaction leaves the previous checkpoint unchanged.

Checkpoint updates use optimistic concurrency checks to prevent stale
checkpoint state from silently overwriting a newer update. The legacy
collector fallback saves its checkpoint separately from event processing.

If `journalctl` rejects a saved cursor or otherwise fails, collection raises
an error. Automatic cursor reseeding or journal recovery is not implemented.

## 4. Processing and Detection Scope

All normalized Linux events are passed to the existing EventProcessor.

The default API detection engine registers `PHY-AUTH-001`, which detects
repeated failed authentication attempts. The Windows ingestion script
additionally registers `PHY-WIN-LOG-001` for Windows event-log clearing
activity.

Sudo and systemd collectors provide normalized telemetry to the processing
pipeline, but dedicated production detection rules for sudo commands,
service failures, or host power events have not yet been implemented.

Collector-driven ingestion persists raw source payloads and normalized
event records in the `events` table. The `detection_events` association
table links generated detections to their source events. Collected-event
persistence, detection and incident persistence, and checkpoint advancement
are committed within one database transaction.

The API processing path persists detections and incidents but does not
independently persist submitted raw events.

The REST API does not automatically start collector-driven ingestion.

## 5. Current Limitations

- Collection is invoked through `run_once()`; no built-in scheduler or
  always-on background worker is present.
- Completeness depends on source log availability, host permissions,
  and journald retention.
- The first journal collection is bounded by the configured entry limit.
- Automatic recovery from expired or invalid journal cursors is not present.
- Windows JSONL ingestion is implemented separately; network-device,
  cloud, and threat-intelligence telemetry are not yet implemented.
- Dedicated production detection rules for sudo and systemd events remain
  future work.

## 6. Relevant Tests

Linux telemetry tests are located in:

- `tests/test_linux_auth_normalizer.py`
- `tests/test_linux_sudo_normalizer.py`
- `tests/test_linux_sudo_collector.py`
- `tests/test_linux_systemd_normalizer.py`
- `tests/test_linux_systemd_collector.py`
- `tests/test_ingestion.py`

Run the full project test suite with:

```bash
pytest -q
