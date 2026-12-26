import time
from threading import Event, Thread

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from engine.connectors.runtime import ConnectorRuntimeManager
from engine.database.base import Base
from engine.database.models import AnalystUser, ConnectorRegistry


@pytest.fixture
def runtime_session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, record):
        connection.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)

    factory = sessionmaker(
        bind=engine,
        expire_on_commit=False,
    )

    with factory() as session:
        admin = AnalystUser(
            username="runtime.admin",
            password_hash="test-password-hash",
            role="admin",
        )
        session.add(admin)
        session.commit()
        admin_id = admin.user_id

    yield factory, admin_id

    Base.metadata.drop_all(engine)
    engine.dispose()


def add_connector(factory, admin_id, *, name, enabled=True, path=None):
    with factory() as session:
        record = ConnectorRegistry(
            name=name,
            connector_type="fake",
            enabled=enabled,
            configuration={"path": path or name},
            created_by_user_id=admin_id,
        )
        session.add(record)
        session.commit()
        return record.connector_id


class FakeConnector:
    def __init__(self, source_id):
        self.source_id = source_id


class FakeIngestion:
    instances = []
    run_callback = None

    def __init__(self, connector, processor):
        self.connector = connector
        self.processor = processor
        self.instances.append(self)

    def run_once(self):
        callback = type(self).run_callback
        if callback is not None:
            callback(self)


def make_manager(
    factory,
    *,
    source_id_factory=None,
    poll_interval=60,
    shutdown_timeout=1,
):
    def connector_factory(connector_type, configuration):
        source_id = (
            source_id_factory(configuration)
            if source_id_factory
            else f"fake:{configuration['path']}"
        )
        return FakeConnector(source_id)

    return ConnectorRuntimeManager(
        session_factory=factory,
        processor=object(),
        poll_interval=poll_interval,
        shutdown_timeout=shutdown_timeout,
        connector_factory=connector_factory,
    )


def wait_until(predicate, timeout=2):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)

    return predicate()


@pytest.fixture(autouse=True)
def reset_fake_ingestion():
    FakeIngestion.instances = []
    FakeIngestion.run_callback = None


def test_runtime_starts_only_enabled_connectors(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory

    add_connector(
        factory,
        admin_id,
        name="Enabled connector",
        enabled=True,
    )
    add_connector(
        factory,
        admin_id,
        name="Disabled connector",
        enabled=False,
    )

    ran = Event()
    FakeIngestion.run_callback = lambda ingestion: ran.set()
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)

    manager.start()

    try:
        assert ran.wait(2)
        statuses = manager.get_status()

        assert len(statuses) == 1
        assert statuses[0].name == "Enabled connector"
        assert statuses[0].status == "running"
    finally:
        manager.stop()


def test_runtime_reconcile_does_not_duplicate_unchanged_worker(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory

    add_connector(factory, admin_id, name="Stable connector")

    ran = Event()
    FakeIngestion.run_callback = lambda ingestion: ran.set()
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)
    manager.start()

    try:
        assert ran.wait(2)
        manager.reconcile()

        assert len(FakeIngestion.instances) == 1
        assert len(manager.get_status()) == 1
    finally:
        manager.stop()


def test_runtime_rejects_duplicate_source_ids(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory

    add_connector(
        factory,
        admin_id,
        name="First connector",
        path="first",
    )
    add_connector(
        factory,
        admin_id,
        name="Second connector",
        path="second",
    )

    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(
        factory,
        source_id_factory=lambda configuration: "shared-source",
    )

    manager.start()

    try:
        statuses = manager.get_status()

        assert len(statuses) == 2
        assert all(item.status == "failed" for item in statuses)
        assert all(
            "Duplicate source_id" in item.last_error
            for item in statuses
        )
        assert FakeIngestion.instances == []
    finally:
        manager.stop()


def test_runtime_marks_worker_degraded_after_collection_failure(
    runtime_session_factory,
    monkeypatch,
    caplog,
):
    factory, admin_id = runtime_session_factory

    add_connector(factory, admin_id, name="Failing connector")

    attempted = Event()

    def fail_collection(ingestion):
        attempted.set()
        raise RuntimeError(
            "simulated collection failure; token=secret-test-value"
        )

    FakeIngestion.run_callback = fail_collection
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)
    manager.start()

    try:
        assert attempted.wait(2)

        assert wait_until(
            lambda: (
                manager.get_status()[0].status == "degraded"
            )
        )

        status = manager.get_status()[0]

        assert status.consecutive_failures >= 1
        assert status.last_error == (
            "Connector execution failed (RuntimeError)."
        )
        assert "secret-test-value" not in status.last_error
        assert "simulated collection failure" not in status.last_error

        # Neither logs nor runtime status should expose exception details.
        assert "RuntimeError" in caplog.text
        assert "simulated collection failure" not in caplog.text
        assert "secret-test-value" not in caplog.text
    finally:
        manager.stop()


def test_runtime_shutdown_stops_worker(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory

    add_connector(factory, admin_id, name="Shutdown connector")

    ran = Event()
    FakeIngestion.run_callback = lambda ingestion: ran.set()
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)
    manager.start()

    assert ran.wait(2)

    manager.stop()

    statuses = manager.get_status()

    assert len(statuses) == 1
    assert statuses[0].status == "stopped"


def test_runtime_rejects_invalid_poll_interval(runtime_session_factory):
    factory, _ = runtime_session_factory

    with pytest.raises(ValueError):
        make_manager(factory, poll_interval=0)


def test_runtime_can_restart_after_normal_shutdown(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory
    add_connector(factory, admin_id, name="Restart connector")

    first_run = Event()
    second_run = Event()
    run_count = []

    def track_runs(ingestion):
        run_count.append(ingestion)
        if len(run_count) == 1:
            first_run.set()
        elif len(run_count) == 2:
            second_run.set()

    FakeIngestion.run_callback = track_runs
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)

    try:
        manager.start()
        assert first_run.wait(2)

        manager.stop()
        assert manager.get_status()[0].status == "stopped"

        manager.start()
        assert second_run.wait(2)

        assert len(FakeIngestion.instances) == 2
        assert manager.get_status()[0].status == "running"
    finally:
        manager.stop()


def test_runtime_replaces_worker_after_timed_out_worker_exits(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory
    connector_id = add_connector(
        factory,
        admin_id,
        name="Slow shutdown connector",
    )

    entered = Event()
    release = Event()
    replacement_ran = Event()

    def block_first_worker(ingestion):
        if ingestion is FakeIngestion.instances[0]:
            entered.set()
            release.wait(3)
        else:
            replacement_ran.set()

    FakeIngestion.run_callback = block_first_worker
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory, shutdown_timeout=0.05)

    try:
        manager.start()
        assert entered.wait(2)

        original_worker = manager._workers[connector_id]

        manager.stop()

        assert original_worker.thread.is_alive()
        assert manager.get_status()[0].status == "degraded"
        assert "shutdown timeout" in manager.get_status()[0].last_error

        # Change configuration while the original worker is still alive.
        with factory() as session:
            connector = session.get(ConnectorRegistry, connector_id)
            connector.configuration = {"path": "updated-path"}
            session.commit()

        # Restarting must not create a second worker while the original
        # collection call is still running.
        manager.start()
        assert len(FakeIngestion.instances) == 1

        release.set()

        assert wait_until(
            lambda: not original_worker.thread.is_alive()
        )

        # Once the old worker has exited, reconciliation must replace it.
        manager.reconcile()

        assert replacement_ran.wait(2)
        assert len(FakeIngestion.instances) == 2
        assert (
            FakeIngestion.instances[1].connector.source_id
            == "fake:updated-path"
        )
        assert manager.get_status()[0].status == "running"
    finally:
        release.set()
        manager.stop()




def test_runtime_isolates_invalid_stored_configuration(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory

    invalid_id = add_connector(
        factory,
        admin_id,
        name="Corrupted connector",
    )
    healthy_id = add_connector(
        factory,
        admin_id,
        name="Healthy connector",
    )

    # Bypass SQLAlchemy's JSON serializer to simulate corrupted stored data.
    with factory() as session:
        session.execute(
            text(
                "UPDATE connector_registry "
                "SET configuration = :configuration "
                "WHERE connector_id = :connector_id"
            ),
            {
                "configuration": "{invalid-json; token=secret-config-value",
                "connector_id": invalid_id,
            },
        )
        session.commit()

    healthy_ran = Event()
    FakeIngestion.run_callback = lambda ingestion: healthy_ran.set()
    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)

    manager.start()

    try:
        assert healthy_ran.wait(2)

        statuses = {
            status.connector_id: status
            for status in manager.get_status()
        }

        assert statuses[invalid_id].status == "failed"
        assert statuses[invalid_id].last_error == (
            "Connector configuration is invalid."
        )
        assert "secret-config-value" not in statuses[invalid_id].last_error
        assert statuses[healthy_id].status == "running"
        assert len(FakeIngestion.instances) == 1
    finally:
        manager.stop()



def test_runtime_sanitises_connector_initialisation_errors(
    runtime_session_factory,
):
    factory, admin_id = runtime_session_factory

    add_connector(
        factory,
        admin_id,
        name="Failing initialisation connector",
    )

    def fail_initialisation(configuration):
        raise RuntimeError(
            "initialisation failed; token=secret-init-value"
        )

    manager = make_manager(
        factory,
        source_id_factory=fail_initialisation,
    )

    manager.start()

    try:
        status = manager.get_status()[0]

        assert status.status == "failed"
        assert status.last_error == (
            "Connector initialisation failed (RuntimeError)."
        )
        assert "secret-init-value" not in status.last_error
    finally:
        manager.stop()


def test_runtime_does_not_start_workers_after_shutdown_during_reconcile(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory
    add_connector(factory, admin_id, name="Shutdown race connector")

    loading = Event()
    release = Event()
    FakeIngestion.run_callback = lambda ingestion: None

    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)
    original_loader = manager._load_enabled_connectors

    def blocked_loader():
        loading.set()
        assert release.wait(2)
        return original_loader()

    manager._load_enabled_connectors = blocked_loader

    starter = Thread(target=manager.start)
    starter.start()

    try:
        assert loading.wait(2)

        manager.stop()
        release.set()

        starter.join(timeout=2)

        assert not starter.is_alive()
        assert manager._workers == {}
        assert manager.get_status() == []
        assert FakeIngestion.instances == []
    finally:
        release.set()
        starter.join(timeout=2)
        manager.stop()


def test_runtime_serializes_concurrent_reconciliations(
    runtime_session_factory,
    monkeypatch,
):
    factory, admin_id = runtime_session_factory
    connector_id = add_connector(
        factory,
        admin_id,
        name="Concurrent reconciliation connector",
        path="old",
    )

    monkeypatch.setattr(
        "engine.connectors.runtime.IngestionService",
        FakeIngestion,
    )

    manager = make_manager(factory)
    manager.start()

    original_loader = manager._load_enabled_connectors
    first_loaded = Event()
    release_first = Event()
    second_entered = Event()
    calls = 0

    def controlled_loader():
        nonlocal calls
        calls += 1
        snapshot = original_loader()

        if calls == 1:
            first_loaded.set()
            assert release_first.wait(3)
        elif calls == 2:
            second_entered.set()

        return snapshot

    manager._load_enabled_connectors = controlled_loader

    first = Thread(target=manager.reconcile)
    second = Thread(target=manager.reconcile)

    try:
        first.start()
        assert first_loaded.wait(2)

        with factory() as session:
            record = session.get(ConnectorRegistry, connector_id)
            record.configuration = {"path": "new"}
            session.commit()

        second.start()
        assert not second_entered.wait(0.2)

        release_first.set()

        first.join(timeout=3)
        second.join(timeout=3)

        assert not first.is_alive()
        assert not second.is_alive()
        assert second_entered.is_set()
        assert manager._workers[connector_id].source_id == "fake:new"
    finally:
        release_first.set()
        first.join(timeout=3)
        second.join(timeout=3)
        manager.stop()
