"""Single-process lifecycle management for registered external connectors."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Event, Lock, RLock, Thread
from typing import Any, Callable

from sqlalchemy import String, cast, select

from engine.connectors import WazuhJSONLConnector
from engine.database.models import ConnectorRegistry
from engine.ingestion import IngestionService
from engine.pipeline.processor import EventProcessor


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ConnectorRuntimeStatus:
    connector_id: str
    name: str
    source_id: str | None
    status: str
    last_run_at: datetime | None
    last_success_at: datetime | None
    consecutive_failures: int
    last_error: str | None


@dataclass
class _Worker:
    connector_id: str
    name: str
    source_id: str
    signature: str
    ingestion: IngestionService
    poll_interval: float
    stop_event: Event = field(default_factory=Event)
    lock: RLock = field(default_factory=RLock)
    status: str = "starting"
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    consecutive_failures: int = 0
    last_error: str | None = None
    thread: Thread | None = None

    def snapshot(self) -> ConnectorRuntimeStatus:
        with self.lock:
            return ConnectorRuntimeStatus(
                connector_id=self.connector_id,
                name=self.name,
                source_id=self.source_id,
                status=self.status,
                last_run_at=self.last_run_at,
                last_success_at=self.last_success_at,
                consecutive_failures=self.consecutive_failures,
                last_error=self.last_error,
            )


class ConnectorRuntimeManager:
    """Reconcile enabled registry entries with one worker per connector.

    This manager is intentionally single-process. Multiple API processes must
    not independently run the same connector against shared checkpoints.
    """

    def __init__(
        self,
        *,
        session_factory,
        processor: EventProcessor,
        poll_interval: float = 5.0,
        shutdown_timeout: float = 10.0,
        connector_factory: Callable[[str, dict[str, Any]], Any] | None = None,
    ) -> None:
        if (
            isinstance(poll_interval, bool)
            or not isinstance(poll_interval, (int, float))
            or poll_interval <= 0
        ):
            raise ValueError("poll_interval must be greater than zero")

        if (
            isinstance(shutdown_timeout, bool)
            or not isinstance(shutdown_timeout, (int, float))
            or shutdown_timeout <= 0
        ):
            raise ValueError("shutdown_timeout must be greater than zero")

        self.session_factory = session_factory
        self.processor = processor
        self.poll_interval = float(poll_interval)
        self.shutdown_timeout = float(shutdown_timeout)
        self.connector_factory = (
            connector_factory or self._default_connector_factory
        )

        self._reconcile_lock = Lock()
        self._lock = RLock()
        self._workers: dict[str, _Worker] = {}
        self._statuses: dict[str, ConnectorRuntimeStatus] = {}
        self._started = False

    @staticmethod
    def _default_connector_factory(
        connector_type: str,
        configuration: dict[str, Any],
    ):
        if connector_type == "wazuh_jsonl":
            return WazuhJSONLConnector(**configuration)

        raise ValueError(f"Unsupported connector type: {connector_type}")

    def _load_enabled_connectors(
        self,
    ) -> tuple[list[dict[str, Any]], dict[str, tuple[dict[str, Any], str]]]:
        """Load enabled connectors while isolating invalid configurations."""

        records = []
        rejected = {}

        with self.session_factory() as session:
            rows = session.execute(
                select(
                    ConnectorRegistry.connector_id,
                    ConnectorRegistry.name,
                    ConnectorRegistry.connector_type,
                    cast(
                        ConnectorRegistry.configuration,
                        String,
                    ).label("configuration_raw"),
                )
                .where(ConnectorRegistry.enabled.is_(True))
                .order_by(ConnectorRegistry.connector_id.asc())
            ).all()

            for row in rows:
                metadata = {
                    "connector_id": row.connector_id,
                    "name": row.name,
                    "connector_type": row.connector_type,
                }

                try:
                    configuration = json.loads(row.configuration_raw)

                    if not isinstance(configuration, dict):
                        raise ValueError(
                            "Connector configuration must be a JSON object"
                        )

                    metadata["configuration"] = json.loads(
                        json.dumps(configuration, allow_nan=False)
                    )
                    records.append(metadata)

                except (TypeError, ValueError):
                    rejected[row.connector_id] = (
                        metadata,
                        "Connector configuration is invalid.",
                    )

        return records, rejected

    @staticmethod
    def _signature(
        connector_type: str,
        configuration: dict[str, Any],
    ) -> str:
        return connector_type + ":" + json.dumps(
            configuration,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True

        self.reconcile()

    def reconcile(self) -> None:
        """Serialize reconciliation operations."""

        with self._reconcile_lock:
            self._reconcile_once()

    def _reconcile_once(self) -> None:
        """Apply the currently committed enabled-connector registry state."""

        with self._lock:
            if not self._started:
                return

        try:
            records, rejected = self._load_enabled_connectors()
        except Exception as exc:
            logger.error(
                "Could not load connector registry for reconciliation: "
                "error_type=%s",
                type(exc).__name__,
            )
            return

        candidates = {}

        for record in records:
            connector_id = record["connector_id"]

            try:
                connector = self.connector_factory(
                    record["connector_type"],
                    record["configuration"],
                )
                source_id = connector.source_id

                if (
                    not isinstance(source_id, str)
                    or not source_id.strip()
                    or len(source_id) > 255
                ):
                    raise ValueError("Connector has an invalid source_id")

                signature = self._signature(
                    record["connector_type"],
                    record["configuration"],
                )

                candidates[connector_id] = (
                    record,
                    connector,
                    source_id,
                    signature,
                )

            except Exception as exc:
                rejected[connector_id] = (
                    record,
                    f"Connector initialisation failed "
                    f"({type(exc).__name__}).",
                )

        # Reject every connector sharing a source_id. This avoids two
        # workers competing to advance the same checkpoint.
        source_groups: dict[str, list[str]] = {}

        for connector_id, candidate in candidates.items():
            source_groups.setdefault(candidate[2], []).append(connector_id)

        for source_id, connector_ids in source_groups.items():
            if len(connector_ids) < 2:
                continue

            message = (
                f"Duplicate source_id {source_id!r} is used by connectors: "
                + ", ".join(sorted(connector_ids))
            )

            for connector_id in connector_ids:
                rejected[connector_id] = (
                    candidates[connector_id][0],
                    message,
                )
                candidates.pop(connector_id, None)

        with self._lock:
            # Shutdown may have completed while the registry was loading.
            # Do not apply a stale reconciliation after the manager stops.
            if not self._started:
                return

            # Stop removed or changed workers before starting replacements.
            for connector_id, worker in list(self._workers.items()):
                candidate = candidates.get(connector_id)

                worker_alive = (
                    worker.thread is not None
                    and worker.thread.is_alive()
                )

                if (
                    candidate is not None
                    and candidate[3] == worker.signature
                    and worker_alive
                ):
                    continue

                self._stop_worker(worker)

                if worker.thread is None or not worker.thread.is_alive():
                    self._workers.pop(connector_id, None)
                    self._statuses[connector_id] = worker.snapshot()

            # Record connectors that could not be constructed safely.
            for connector_id, (record, message) in rejected.items():
                worker = self._workers.get(connector_id)

                if worker is not None:
                    self._stop_worker(worker)

                    if (
                        worker.thread is None
                        or not worker.thread.is_alive()
                    ):
                        self._workers.pop(connector_id, None)

                self._statuses[connector_id] = ConnectorRuntimeStatus(
                    connector_id=connector_id,
                    name=record["name"],
                    source_id=None,
                    status="failed",
                    last_run_at=None,
                    last_success_at=None,
                    consecutive_failures=0,
                    last_error=message,
                )

            # Start missing workers. Existing workers with unchanged
            # configuration remain untouched.
            for connector_id, candidate in candidates.items():
                if connector_id in self._workers:
                    continue

                record, connector, source_id, signature = candidate

                worker = _Worker(
                    connector_id=connector_id,
                    name=record["name"],
                    source_id=source_id,
                    signature=signature,
                    ingestion=IngestionService(
                        connector,
                        self.processor,
                    ),
                    poll_interval=self.poll_interval,
                )

                worker.thread = Thread(
                    target=self._run_worker,
                    args=(worker,),
                    name=f"phylon-connector-{connector_id[:8]}",
                    daemon=True,
                )

                self._workers[connector_id] = worker
                self._statuses[connector_id] = worker.snapshot()
                worker.thread.start()

    def _run_worker(self, worker: _Worker) -> None:
        while not worker.stop_event.is_set():
            with worker.lock:
                worker.last_run_at = datetime.now(timezone.utc)

            try:
                worker.ingestion.run_once()

            except Exception as exc:
                with worker.lock:
                    worker.status = "degraded"
                    worker.consecutive_failures += 1
                    worker.last_error = (
                        f"Connector execution failed "
                        f"({type(exc).__name__})."
                    )

                logger.error(
                    "Connector worker failed: "
                    "connector_id=%s error_type=%s",
                    worker.connector_id,
                    type(exc).__name__,
                )

            else:
                with worker.lock:
                    worker.status = "running"
                    worker.last_success_at = datetime.now(timezone.utc)
                    worker.consecutive_failures = 0
                    worker.last_error = None

            if worker.stop_event.wait(worker.poll_interval):
                break

        with worker.lock:
            worker.status = "stopped"

    def _stop_worker(self, worker: _Worker) -> None:
        worker.stop_event.set()

        if worker.thread is not None:
            worker.thread.join(timeout=self.shutdown_timeout)

        with worker.lock:
            if (
                worker.thread is not None
                and worker.thread.is_alive()
            ):
                worker.status = "degraded"
                worker.last_error = (
                    "Worker did not stop before shutdown timeout."
                )

    def stop(self) -> None:
        with self._lock:
            self._started = False

            for connector_id, worker in list(self._workers.items()):
                self._stop_worker(worker)
                self._statuses[connector_id] = worker.snapshot()

                if (
                    worker.thread is None
                    or not worker.thread.is_alive()
                ):
                    self._workers.pop(connector_id, None)

    def get_status(self) -> list[ConnectorRuntimeStatus]:
        with self._lock:
            statuses = dict(self._statuses)

            for connector_id, worker in self._workers.items():
                statuses[connector_id] = worker.snapshot()

            return sorted(
                statuses.values(),
                key=lambda item: item.connector_id,
            )
