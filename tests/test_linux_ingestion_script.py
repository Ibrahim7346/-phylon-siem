from types import SimpleNamespace

import scripts.ingest_linux as ingest_linux


def install_fakes(monkeypatch, *, failed_sources=None):
    checkpoints = {}
    service_calls = []
    processor = object()
    failed_sources = set(failed_sources or [])

    class FakeAuthCollector:
        def __init__(self, path, **kwargs):
            self.source_id = f"auth:{path}"

    class FakeSudoCollector:
        def __init__(self, path, **kwargs):
            self.source_id = f"sudo:{path}"

    class FakeJournalCollector:
        def __init__(self, journalctl, **kwargs):
            self.source_id = "linux-systemd-journal:test-host"

    class FakeIngestionService:
        def __init__(self, collector, processor):
            self.collector = collector
            self.processor = processor
            service_calls.append(self)

        def run_once(self):
            if self.collector.source_id in failed_sources:
                raise RuntimeError("Simulated source failure")

            checkpoints[self.collector.source_id] = {
                "offset": 100,
                "device_id": 1,
                "inode": 2,
                "journal_cursor": "test-cursor",
            }

            return SimpleNamespace(
                events_processed=2,
                detections=[object()],
                incidents=[],
            )

    monkeypatch.setattr(
        ingest_linux,
        "LinuxAuthLogCollector",
        FakeAuthCollector,
    )
    monkeypatch.setattr(
        ingest_linux,
        "LinuxSudoLogCollector",
        FakeSudoCollector,
    )
    monkeypatch.setattr(
        ingest_linux,
        "LinuxSystemdJournalCollector",
        FakeJournalCollector,
    )
    monkeypatch.setattr(
        ingest_linux,
        "EventProcessor",
        lambda detection_engine: processor,
    )
    monkeypatch.setattr(
        ingest_linux,
        "IngestionService",
        FakeIngestionService,
    )
    monkeypatch.setattr(
        ingest_linux,
        "read_checkpoint",
        lambda source_id: checkpoints.get(source_id),
    )

    return checkpoints, service_calls, processor


def test_main_runs_all_linux_sources_with_shared_processor(
    monkeypatch,
    capsys,
):
    checkpoints, service_calls, processor = install_fakes(monkeypatch)

    result = ingest_linux.main([
        "--year", "2026",
        "--timezone", "UTC",
    ])

    assert result == 0
    assert len(service_calls) == 3
    assert all(
        service.processor is processor
        for service in service_calls
    )
    assert len(checkpoints) == 3

    output = capsys.readouterr().out
    assert "SSH authentication" in output
    assert "Sudo activity" in output
    assert "systemd journal" in output
    assert "Overall status:   SUCCESS" in output


def test_main_can_skip_systemd(
    monkeypatch,
    capsys,
):
    checkpoints, service_calls, processor = install_fakes(monkeypatch)

    result = ingest_linux.main([
        "--year", "2026",
        "--timezone", "UTC",
        "--skip-systemd",
    ])

    assert result == 0
    assert len(service_calls) == 2
    assert len(checkpoints) == 2

    output = capsys.readouterr().out
    assert "systemd collection: DISABLED" in output
    assert "Overall status:   SUCCESS" in output


def test_main_continues_after_a_source_failure(
    monkeypatch,
    capsys,
):
    checkpoints, service_calls, processor = install_fakes(
        monkeypatch,
        failed_sources={"auth:/var/log/auth.log"},
    )

    result = ingest_linux.main([
        "--year", "2026",
        "--timezone", "UTC",
    ])

    assert result == 1
    assert len(service_calls) == 3

    # The failed source has no committed checkpoint.
    assert "auth:/var/log/auth.log" not in checkpoints

    # The remaining sources were still processed.
    assert "sudo:/var/log/auth.log" in checkpoints
    assert "linux-systemd-journal:test-host" in checkpoints

    assert all(
        service.processor is processor
        for service in service_calls
    )

    output = capsys.readouterr().out
    assert "Simulated source failure" in output
    assert "Overall status:   FAILED" in output


def test_run_source_fails_if_checkpoint_is_missing(monkeypatch):
    class FakeCollector:
        source_id = "test-source"

    class FakeService:
        def __init__(self, collector, processor):
            pass

        def run_once(self):
            return SimpleNamespace(
                events_processed=0,
                detections=[],
                incidents=[],
            )

    monkeypatch.setattr(
        ingest_linux,
        "IngestionService",
        FakeService,
    )
    monkeypatch.setattr(
        ingest_linux,
        "read_checkpoint",
        lambda source_id: None,
    )

    import pytest

    with pytest.raises(
        RuntimeError,
        match="Checkpoint was not saved",
    ):
        ingest_linux.run_source(
            "Test source",
            FakeCollector(),
            object(),
        )


def test_main_rejects_invalid_timezone(monkeypatch):
    import pytest

    with pytest.raises(SystemExit) as exc:
        ingest_linux.main([
            "--timezone", "Invalid/Timezone",
        ])

    assert exc.value.code == 2
