from datetime import timezone

import pytest
from sqlalchemy import create_engine, event, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.collectors.linux_auth import LinuxAuthLogCollector
from engine.database.base import Base
from engine.database.models import (
    CollectorCheckpoint,
    DetectionEvent,
    DetectionRecord,
    EventRecord,
    IncidentRecord,
)
from engine.detectors.brute_force import detect_brute_force
from engine.detectors.engine import DetectionEngine
from engine.ingestion import IngestionService
from engine.pipeline.processor import EventProcessor


@pytest.fixture
def session_factory():
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(test_engine, "connect")
    def enable_foreign_keys(connection, record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(test_engine)

    factory = sessionmaker(
        bind=test_engine,
        expire_on_commit=False,
    )

    yield factory

    Base.metadata.drop_all(test_engine)
    test_engine.dispose()


def make_auth_log(tmp_path):
    log_file = tmp_path / "auth.log"

    log_file.write_text(
        "\n".join([
            "Nov 07 10:30:12 ubuntu sshd[1234]: Failed password for alice from 192.168.1.10 port 54321 ssh2",
            "Nov 07 10:30:42 ubuntu sshd[1235]: Failed password for alice from 192.168.1.10 port 54322 ssh2",
            "Nov 07 10:31:12 ubuntu sshd[1236]: Failed password for alice from 192.168.1.10 port 54323 ssh2",
            "Nov 07 10:31:42 ubuntu sshd[1237]: Failed password for alice from 192.168.1.10 port 54324 ssh2",
            "Nov 07 10:32:12 ubuntu sshd[1238]: Failed password for alice from 192.168.1.10 port 54325 ssh2",
        ]) + "\n",
        encoding="utf-8",
    )

    return log_file


def count_records(session_factory, model):
    with session_factory() as session:
        return session.scalar(
            select(func.count()).select_from(model)
        )


def make_ingestion_service(log_file, session_factory):
    collector = LinuxAuthLogCollector(
        log_file,
        year=2026,
        log_timezone=timezone.utc,
    )

    detection_engine = DetectionEngine(
        rules=[detect_brute_force],
    )

    processor = EventProcessor(
        detection_engine=detection_engine,
        session_factory=session_factory,
    )

    return IngestionService(
        collector=collector,
        processor=processor,
    )


def test_ingestion_collects_detects_and_persists_events(
    tmp_path,
    session_factory,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    result = service.run_once()

    assert len(result.detections) == 1
    assert result.incidents == []

    detection = result.detections[0]

    assert detection.rule_id == "PHY-AUTH-001"
    assert detection.source_ip == "192.168.1.10"
    assert detection.username == "alice"
    assert detection.event_count == 5
    assert len(detection.event_ids) == 5

    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, IncidentRecord) == 0


def test_ingestion_suppresses_duplicate_events_on_repeat_run(
    tmp_path,
    session_factory,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    first_result = service.run_once()
    second_result = service.run_once()

    assert len(first_result.detections) == 1
    assert first_result.incidents == []

    assert second_result.detections == []
    assert second_result.incidents == []

    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, IncidentRecord) == 0



def get_checkpoint(session_factory, source_id):
    with session_factory() as session:
        return session.get(CollectorCheckpoint, source_id)


def test_ingestion_persists_collector_checkpoint(
    tmp_path,
    session_factory,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    service.run_once()

    source_id = f"linux-auth:{log_file.resolve()}"
    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint is not None
    assert checkpoint.byte_offset == log_file.stat().st_size
    assert checkpoint.device_id == log_file.stat().st_dev
    assert checkpoint.inode == log_file.stat().st_ino
    assert checkpoint.content_fingerprint is not None
    assert len(checkpoint.content_fingerprint) == 64


def test_ingestion_processes_only_new_log_entries(
    tmp_path,
    session_factory,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    first_result = service.run_once()
    first_checkpoint = get_checkpoint(
        session_factory,
        f"linux-auth:{log_file.resolve()}",
    )

    new_entry = (
        "Nov 07 10:33:12 ubuntu sshd[1239]: "
        "Failed password for charlie from 192.168.1.30 "
        "port 54326 ssh2\n"
    )

    with log_file.open("a", encoding="utf-8") as file:
        file.write(new_entry)

    second_result = service.run_once()
    second_checkpoint = get_checkpoint(
        session_factory,
        f"linux-auth:{log_file.resolve()}",
    )

    assert len(first_result.detections) == 1
    assert second_result.detections == []
    assert second_checkpoint.byte_offset > first_checkpoint.byte_offset
    assert second_checkpoint.byte_offset == log_file.stat().st_size
    assert first_checkpoint.content_fingerprint is not None
    assert second_checkpoint.content_fingerprint is not None
    assert len(second_checkpoint.content_fingerprint) == 64
    assert second_checkpoint.content_fingerprint != first_checkpoint.content_fingerprint


def test_failed_processing_does_not_advance_checkpoint(
    tmp_path,
    session_factory,
    monkeypatch,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    service.run_once()

    source_id = f"linux-auth:{log_file.resolve()}"
    original_checkpoint = get_checkpoint(session_factory, source_id)
    original_offset = original_checkpoint.byte_offset
    original_fingerprint = original_checkpoint.content_fingerprint

    with log_file.open("a", encoding="utf-8") as file:
        file.write(
            "Nov 07 10:33:12 ubuntu sshd[1239]: "
            "Failed password for charlie from 192.168.1.30 "
            "port 54326 ssh2\n"
        )

    def fail_processing(events, **kwargs):
        raise RuntimeError("Simulated processing failure")

    monkeypatch.setattr(service.processor, "process_collected", fail_processing)

    with pytest.raises(RuntimeError, match="Simulated processing failure"):
        service.run_once()

    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint.byte_offset == original_offset
    assert checkpoint.content_fingerprint == original_fingerprint


def test_ingestion_supports_incremental_collector_without_log_path(
    session_factory,
):
    from types import SimpleNamespace

    class CustomCollector:
        source_id = "custom-source:unit-test"

        def collect(self):
            return []

        def collect_incremental(self, **kwargs):
            assert kwargs == {
                "byte_offset": 0,
                "device_id": None,
                "inode": None,
                "content_fingerprint": None,
            }
            return SimpleNamespace(
                events=[],
                device_id=10,
                inode=20,
                next_offset=100,
                content_fingerprint="test-fingerprint",
            )

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[]),
        session_factory=session_factory,
    )

    service = IngestionService(
        collector=CustomCollector(),
        processor=processor,
    )

    service.run_once()

    with session_factory() as session:
        checkpoint = session.get(
            CollectorCheckpoint,
            "custom-source:unit-test",
        )

    assert checkpoint is not None
    assert checkpoint.device_id == 10
    assert checkpoint.inode == 20
    assert checkpoint.byte_offset == 100
    assert checkpoint.content_fingerprint == "test-fingerprint"


def test_incremental_collector_requires_source_id(session_factory):
    from types import SimpleNamespace

    class CollectorWithoutSourceId:
        def collect(self):
            return []

        def collect_incremental(self, **kwargs):
            raise AssertionError("Should not collect without a source_id.")

    service = IngestionService(
        collector=CollectorWithoutSourceId(),
        processor=SimpleNamespace(session_factory=session_factory),
    )

    with pytest.raises(
        ValueError,
        match="Incremental collectors must provide a non-empty source_id",
    ):
        service.run_once()


def test_sudo_ingestion_collects_detects_and_persists_checkpoint(
    tmp_path,
    session_factory,
):
    from engine.collectors.linux_sudo import LinuxSudoLogCollector
    from engine.models.detection import Detection
    from engine.models.event import EventSeverity

    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Nov 07 10:30:12 ubuntu sudo[1234]: "
        "alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/id\n",
        encoding="utf-8",
    )

    collector = LinuxSudoLogCollector(
        log_file,
        year=2026,
        log_timezone=timezone.utc,
    )

    def detect_sudo_command(events):
        sudo_events = [
            event
            for event in events
            if event.event_action == "sudo_command"
        ]

        if not sudo_events:
            return []

        first_event = sudo_events[0]

        return [
            Detection(
                rule_id="PHY-TEST-SUDO-001",
                title="Test sudo command detection",
                description="A sudo command was observed.",
                severity=EventSeverity.MEDIUM,
                source_host=first_event.source_host,
                username=first_event.username,
                process_name=first_event.process_name,
                event_category=first_event.event_category,
                event_action=first_event.event_action,
                first_seen=first_event.timestamp,
                last_seen=first_event.timestamp,
                event_count=len(sudo_events),
                event_ids=[event.event_id for event in sudo_events],
            )
        ]

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_sudo_command],
        ),
        session_factory=session_factory,
    )

    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    result = service.run_once()

    assert len(result.detections) == 1
    assert result.detections[0].rule_id == "PHY-TEST-SUDO-001"
    assert result.detections[0].username == "alice"
    assert result.detections[0].event_action == "sudo_command"

    source_id = collector.source_id
    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint is not None
    assert checkpoint.byte_offset == log_file.stat().st_size
    assert checkpoint.content_fingerprint is not None

    assert count_records(session_factory, DetectionRecord) == 1

    # A second run must not create another detection.
    second_result = service.run_once()

    assert second_result.detections == []
    assert count_records(session_factory, DetectionRecord) == 1


def test_systemd_journal_ingestion_processes_events_and_persists_cursor(
    session_factory,
):
    from types import SimpleNamespace

    from engine.models.event import EventSeverity, SecurityEvent

    class FakeJournalCollector:
        source_id = "linux-systemd-journal:test-machine"

        def __init__(self):
            self.received_cursors = []

        def collect_journal_incremental(self, *, cursor=None):
            self.received_cursors.append(cursor)

            if cursor is None:
                event = SecurityEvent(
                    event_id="linux-systemd-test-event",
                    timestamp="2026-11-21T10:00:00Z",
                    source_host="ubuntu",
                    source_type="linux",
                    event_category="system",
                    event_action="service_started",
                    process_name="systemd",
                    severity=EventSeverity.INFO,
                    attributes={"unit": "example.service"},
                )
                return SimpleNamespace(
                    events=[event],
                    next_cursor="s=first-cursor",
                )

            return SimpleNamespace(
                events=[],
                next_cursor="s=second-cursor",
            )

    collector = FakeJournalCollector()
    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[]),
        session_factory=session_factory,
    )
    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    processed_events = []
    original_process = processor.process

    def capture_processing(events):
        processed_events.extend(events)
        return original_process(events)

    processor.process = capture_processing

    service.run_once()

    assert len(processed_events) == 1
    assert processed_events[0].event_action == "service_started"
    assert processed_events[0].attributes["unit"] == "example.service"

    checkpoint = get_checkpoint(session_factory, collector.source_id)

    assert checkpoint is not None
    assert checkpoint.journal_cursor == "s=first-cursor"

    service.run_once()

    assert collector.received_cursors == [
        None,
        "s=first-cursor",
    ]

    checkpoint = get_checkpoint(session_factory, collector.source_id)

    assert checkpoint.journal_cursor == "s=second-cursor"


def test_failed_systemd_processing_does_not_advance_journal_cursor(
    session_factory,
    monkeypatch,
):
    from types import SimpleNamespace

    class FakeJournalCollector:
        source_id = "linux-systemd-journal:failure-test"

        def collect_journal_incremental(self, *, cursor=None):
            return SimpleNamespace(
                events=[],
                next_cursor="s=uncommitted-cursor",
            )

    collector = FakeJournalCollector()
    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[]),
        session_factory=session_factory,
    )
    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    def fail_processing(events):
        raise RuntimeError("Simulated journal processing failure")

    monkeypatch.setattr(processor, "process", fail_processing)

    with pytest.raises(
        RuntimeError,
        match="Simulated journal processing failure",
    ):
        service.run_once()

    checkpoint = get_checkpoint(session_factory, collector.source_id)

    assert checkpoint is None


def test_windows_log_clearing_end_to_end_ingestion(
    tmp_path,
    session_factory,
):
    import json

    from engine.collectors.windows_jsonl import WindowsJSONLCollector
    from engine.detectors.windows_log_clearing import (
        detect_windows_log_clearing,
    )
    from engine.models.event import EventSeverity

    jsonl_file = tmp_path / "Security.jsonl"

    record = {
        "computer": "DESKTOP-TEST",
        "channel": "Security",
        "provider": "Microsoft-Windows-Eventlog",
        "event_id": 1102,
        "record_id": 90001,
        "version": 0,
        "time_created_utc": "2026-11-25T10:30:00.000Z",
        "data": {
            "SubjectUserName": "alice",
            "SubjectDomainName": "DESKTOP-TEST",
        },
        "message": "The audit log was cleared.",
    }

    jsonl_file.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    collector = WindowsJSONLCollector(jsonl_file)

    processor = EventProcessor(
        detection_engine=DetectionEngine(
            rules=[detect_windows_log_clearing],
        ),
        session_factory=session_factory,
    )

    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    result = service.run_once()

    assert len(result.detections) == 1
    assert result.incidents == []

    detection = result.detections[0]

    assert detection.rule_id == "PHY-WIN-LOG-001"
    assert detection.severity == EventSeverity.HIGH
    assert detection.source_host == "DESKTOP-TEST"
    assert detection.username == "alice"
    assert detection.event_action == "security_log_cleared"
    assert detection.event_count == 1

    assert count_records(session_factory, DetectionRecord) == 1
    assert count_records(session_factory, IncidentRecord) == 0

    source_id = f"windows-jsonl:{jsonl_file.resolve()}"
    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint is not None
    assert checkpoint.byte_offset == jsonl_file.stat().st_size
    assert checkpoint.content_fingerprint is not None


def test_checkpoint_write_failure_rolls_back_entire_ingestion_batch(
    tmp_path,
    session_factory,
    monkeypatch,
):
    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)

    # Establish an existing checkpoint and baseline database state.
    service.run_once()

    source_id = f"linux-auth:{log_file.resolve()}"
    original_checkpoint = get_checkpoint(session_factory, source_id)

    original_offset = original_checkpoint.byte_offset
    original_fingerprint = original_checkpoint.content_fingerprint

    baseline_events = count_records(session_factory, EventRecord)
    baseline_detections = count_records(session_factory, DetectionRecord)
    baseline_links = count_records(session_factory, DetectionEvent)
    baseline_incidents = count_records(session_factory, IncidentRecord)

    # Add five new failed logins that should produce another detection.
    with log_file.open("a", encoding="utf-8") as file:
        for index in range(5):
            file.write(
                f"Nov 07 10:4{index}:12 ubuntu sshd[200{index}]: "
                "Failed password for charlie from 192.168.1.30 "
                f"port 5500{index} ssh2\n"
            )

    # Flush the checkpoint write, then simulate a failure before commit.
    from engine.ingestion import service as ingestion_service_module

    original_save = ingestion_service_module.save_collector_checkpoint

    def fail_after_checkpoint_flush(session, **kwargs):
        original_save(session, **kwargs)
        raise RuntimeError("Simulated checkpoint persistence failure")

    monkeypatch.setattr(
        ingestion_service_module,
        "save_collector_checkpoint",
        fail_after_checkpoint_flush,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated checkpoint persistence failure",
    ):
        service.run_once()

    # No part of the failed batch should have been committed.
    assert count_records(session_factory, EventRecord) == baseline_events
    assert count_records(session_factory, DetectionRecord) == baseline_detections
    assert count_records(session_factory, DetectionEvent) == baseline_links
    assert count_records(session_factory, IncidentRecord) == baseline_incidents

    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint.byte_offset == original_offset
    assert checkpoint.content_fingerprint == original_fingerprint


def test_stale_checkpoint_race_rolls_back_entire_ingestion_batch(
    tmp_path,
    session_factory,
    monkeypatch,
):
    from engine.database.repository import (
        CheckpointConflictError,
        checkpoint_snapshot,
        get_collector_checkpoint,
        save_collector_checkpoint,
    )

    log_file = make_auth_log(tmp_path)
    service = make_ingestion_service(log_file, session_factory)
    source_id = service.collector.source_id
    file_stat = log_file.stat()

    # Establish the initial checkpoint before collection.
    with session_factory() as session:
        with session.begin():
            save_collector_checkpoint(
                session,
                source_id=source_id,
                device_id=file_stat.st_dev,
                inode=file_stat.st_ino,
                byte_offset=0,
                content_fingerprint=None,
                expected_checkpoint=None,
            )

    original_collect = service.collector.collect_incremental
    collected_batches = []

    def collect_then_advance_checkpoint(**kwargs):
        batch = original_collect(**kwargs)
        collected_batches.append(batch)

        # Simulate another worker committing the checkpoint first.
        with session_factory() as session:
            with session.begin():
                current = get_collector_checkpoint(session, source_id)

                save_collector_checkpoint(
                    session,
                    source_id=source_id,
                    device_id=batch.device_id,
                    inode=batch.inode,
                    byte_offset=batch.next_offset,
                    content_fingerprint=batch.content_fingerprint,
                    expected_checkpoint=checkpoint_snapshot(current),
                )

        return batch

    monkeypatch.setattr(
        service.collector,
        "collect_incremental",
        collect_then_advance_checkpoint,
    )

    with pytest.raises(CheckpointConflictError):
        service.run_once()

    assert len(collected_batches) == 1
    batch = collected_batches[0]

    # The losing worker must not persist any part of its ingestion batch.
    assert count_records(session_factory, EventRecord) == 0
    assert count_records(session_factory, DetectionRecord) == 0
    assert count_records(session_factory, DetectionEvent) == 0
    assert count_records(session_factory, IncidentRecord) == 0

    # The winning worker's checkpoint must remain untouched.
    checkpoint = get_checkpoint(session_factory, source_id)

    assert checkpoint is not None
    assert checkpoint.byte_offset == batch.next_offset
    assert checkpoint.device_id == batch.device_id
    assert checkpoint.inode == batch.inode
    assert checkpoint.content_fingerprint == batch.content_fingerprint


def test_systemd_ingestion_atomically_replays_and_advances_past_unsupported_entries(
    session_factory,
    monkeypatch,
):
    import importlib
    import json
    import subprocess

    from engine.collectors.linux_systemd import (
        LinuxSystemdJournalCollector,
    )
    from engine.database.repository import save_journal_checkpoint

    supported_entry = {
        "__CURSOR": "cursor-supported",
        "__REALTIME_TIMESTAMP": "1795293408526333",
        "_HOSTNAME": "ubuntu",
        "_BOOT_ID": "test-boot",
        "_COMM": "systemd",
        "_SYSTEMD_UNIT": "init.scope",
        "UNIT": "nginx.service",
        "JOB_TYPE": "start",
        "JOB_RESULT": "done",
        "PRIORITY": "6",
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
        "MESSAGE": "Started nginx.service.",
    }

    unsupported_entry = {
        **supported_entry,
        "__CURSOR": "cursor-unsupported",
        "MESSAGE_ID": "unrelated-message",
        "MESSAGE": "An unrelated journal entry.",
    }

    raw_supported = json.dumps(supported_entry) + "\n"

    journal_output = (
        raw_supported
        + json.dumps(unsupported_entry)
        + "\n"
        + "-- cursor: cursor-unsupported\n"
    )

    journal_calls = []

    def fake_journalctl(command, **kwargs):
        journal_calls.append(command)

        return subprocess.CompletedProcess(
            command,
            0,
            stdout=journal_output,
            stderr="",
        )

    collector_module = importlib.import_module(
        "engine.collectors.linux_systemd"
    )
    ingestion_module = importlib.import_module(
        "engine.ingestion.service"
    )

    monkeypatch.setattr(
        collector_module.subprocess,
        "run",
        fake_journalctl,
    )

    collector = LinuxSystemdJournalCollector(
        journalctl_path="/fake/journalctl",
    )

    # Establish a previously committed cursor.
    previous_cursor = "cursor-before-batch"

    with session_factory() as session:
        with session.begin():
            save_journal_checkpoint(
                session,
                source_id=collector.source_id,
                journal_cursor=previous_cursor,
                expected_checkpoint=None,
            )

    processor = EventProcessor(
        detection_engine=DetectionEngine(rules=[]),
        session_factory=session_factory,
    )

    service = IngestionService(
        collector=collector,
        processor=processor,
    )

    # Fail after the checkpoint has been flushed but before commit.
    original_save = ingestion_module.save_journal_checkpoint

    def fail_after_checkpoint_flush(session, **kwargs):
        original_save(session, **kwargs)
        raise RuntimeError("Simulated journal checkpoint failure")

    monkeypatch.setattr(
        ingestion_module,
        "save_journal_checkpoint",
        fail_after_checkpoint_flush,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated journal checkpoint failure",
    ):
        service.run_once()

    # The event and attempted cursor advancement must both roll back.
    assert count_records(session_factory, EventRecord) == 0

    checkpoint = get_checkpoint(session_factory, collector.source_id)
    assert checkpoint.journal_cursor == previous_cursor

    # Restore checkpoint persistence and replay the same journal batch.
    monkeypatch.setattr(
        ingestion_module,
        "save_journal_checkpoint",
        original_save,
    )

    result = service.run_once()

    assert result.detections == []
    assert count_records(session_factory, EventRecord) == 1

    # Both attempts must start after the last committed cursor.
    assert len(journal_calls) == 2

    for command in journal_calls:
        assert f"--after-cursor={previous_cursor}" in command

    # The unsupported record is skipped, but its cursor is checkpointed.
    checkpoint = get_checkpoint(session_factory, collector.source_id)
    assert checkpoint.journal_cursor == "cursor-unsupported"

    # The original supported journal JSON is retained without reconstruction.
    with session_factory() as session:
        record = session.scalar(
            select(EventRecord)
        )

        assert record is not None
        assert record.raw_payload == raw_supported
        assert record.raw_payload_format == "json"
        assert record.source_id == collector.source_id
        assert record.source_record_id == "cursor-supported"
