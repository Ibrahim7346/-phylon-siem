from types import SimpleNamespace

import pytest

import scripts.ingest_wazuh as ingest_wazuh


def install_fakes(
    monkeypatch,
    *,
    processing_error=None,
    missing_after=False,
):
    calls = []
    connector = SimpleNamespace(source_id="wazuh-test-source")

    class FakeConnector:
        def __init__(self, path, *, manager_name=None):
            calls.append(("connector", path, manager_name))
            self.source_id = connector.source_id

    class FakeDetectionEngine:
        def __init__(self, *, rules):
            calls.append(("detection_engine", rules))

    class FakeProcessor:
        def __init__(self, *, detection_engine):
            calls.append(("processor", detection_engine))

    class FakeIngestionService:
        def __init__(self, collector, processor):
            calls.append(("service", collector, processor))

        def run_once(self):
            calls.append(("run_once",))

            if processing_error:
                raise processing_error

            return SimpleNamespace(
                events_processed=3,
                detections=[],
                incidents=[],
            )

    checkpoints = iter([
        {
            "checkpoint_data": {
                "version": 1,
                "byte_offset": 100,
            },
            "revision": 0,
        },
        None if missing_after else {
            "checkpoint_data": {
                "version": 1,
                "byte_offset": 250,
            },
            "revision": 1,
        },
    ])

    monkeypatch.setattr(
        ingest_wazuh,
        "WazuhJSONLConnector",
        FakeConnector,
    )
    monkeypatch.setattr(
        ingest_wazuh,
        "DetectionEngine",
        FakeDetectionEngine,
    )
    monkeypatch.setattr(
        ingest_wazuh,
        "EventProcessor",
        FakeProcessor,
    )
    monkeypatch.setattr(
        ingest_wazuh,
        "IngestionService",
        FakeIngestionService,
    )
    monkeypatch.setattr(
        ingest_wazuh,
        "read_checkpoint",
        lambda source_id: next(checkpoints),
    )

    return calls


def test_main_successfully_runs_wazuh_ingestion(
    tmp_path,
    monkeypatch,
    capsys,
):
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    calls = install_fakes(monkeypatch)

    result = ingest_wazuh.main([
        "--alerts-file", str(alerts_file),
        "--manager-name", "test-manager",
    ])

    assert result == 0
    assert ("connector", alerts_file, "test-manager") in calls
    assert ("detection_engine", []) in calls
    assert ("run_once",) in calls

    service_call = next(
        call for call in calls if call[0] == "service"
    )
    assert service_call[1].source_id == "wazuh-test-source"

    output = capsys.readouterr().out
    assert "Events processed: 3" in output
    assert "Previous checkpoint: 100" in output
    assert "Previous checkpoint revision: 0" in output
    assert "New checkpoint: 250 bytes" in output
    assert "Checkpoint revision: 1" in output
    assert "Status: SUCCESS" in output


def test_main_reports_processing_failure(
    tmp_path,
    monkeypatch,
    capsys,
):
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    install_fakes(
        monkeypatch,
        processing_error=RuntimeError("Simulated processing failure"),
    )

    result = ingest_wazuh.main(["--alerts-file", str(alerts_file)])

    assert result == 1

    output = capsys.readouterr().out
    assert "INGESTION FAILED" in output
    assert "Simulated processing failure" in output


def test_main_rejects_missing_alerts_file(tmp_path):
    missing_file = tmp_path / "missing-alerts.json"

    with pytest.raises(SystemExit) as exc:
        ingest_wazuh.main(["--alerts-file", str(missing_file)])

    assert exc.value.code == 2


def test_main_rejects_empty_manager_name(tmp_path):
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        ingest_wazuh.main([
            "--alerts-file", str(alerts_file),
            "--manager-name", "   ",
        ])

    assert exc.value.code == 2


def test_main_fails_if_checkpoint_is_missing_after_ingestion(
    tmp_path,
    monkeypatch,
    capsys,
):
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text("", encoding="utf-8")

    install_fakes(monkeypatch, missing_after=True)

    result = ingest_wazuh.main(["--alerts-file", str(alerts_file)])

    assert result == 1
    assert "Wazuh checkpoint was not saved" in capsys.readouterr().out
