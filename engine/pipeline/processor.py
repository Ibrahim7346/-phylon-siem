from dataclasses import dataclass
from datetime import timedelta
from functools import partial
from threading import RLock
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from engine.correlation.engine import (
    correlate_detections,
    detection_matches_incident,
)
from engine.database.config import SessionLocal
from engine.database.models import (
    DetectionRecord,
    DetectionRuleSetting,
    EventRecord,
    IncidentRecord,
)
from engine.database.repository import (
    enrich_incident,
    link_detection_events,
    save_detection_if_absent,
    save_event,
    save_incident,
    verify_event_record_integrity,
)
from engine.detectors.engine import DetectionEngine
from engine.detectors.catalogue import DETECTION_RULES_BY_FUNCTION
from engine.models.collected_event import CollectedEvent
from engine.models.detection import Detection
from engine.models.event import SecurityEvent
from engine.models.incident import Incident


@dataclass
class ProcessingResult:
    """Results produced by one event-processing batch."""

    detections: list[Detection]
    incidents: list[Incident]
    events_processed: int = 0


def _detection_from_record(record: DetectionRecord) -> Detection:
    """Convert a persisted detection into the public Pydantic model."""

    return Detection(
        detection_id=record.detection_id,
        rule_id=record.rule_id,
        title=record.title,
        description=record.description,
        severity=record.severity,
        source_host=record.source_host,
        source_ip=record.source_ip,
        destination_ip=record.destination_ip,
        username=record.username,
        process_name=record.process_name,
        event_category=record.event_category,
        event_action=record.event_action,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        event_count=record.event_count,
        event_ids=list(record.event_ids),
        attributes=dict(record.attributes or {}),
    )


def _incident_from_record(record: IncidentRecord) -> Incident:
    """Convert a persisted incident into the public Pydantic model."""

    return Incident(
        incident_id=record.incident_id,
        title=record.title,
        description=record.description,
        severity=record.severity,
        source_host=record.source_host,
        source_ip=record.source_ip,
        username=record.username,
        correlation_basis=record.correlation_basis,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        detection_ids=list(record.detection_ids),
        rule_ids=list(record.rule_ids),
        event_ids=list(record.event_ids),
    )


class EventProcessor:
    """
    Coordinate detection, persistent incident correlation, and persistence.

    All database writes for a batch are committed in one transaction.
    New detections can enrich existing open or investigating incidents.
    """

    def __init__(
        self,
        detection_engine: DetectionEngine,
        session_factory=SessionLocal,
        correlation_window_seconds: int = 600,
    ):
        if correlation_window_seconds < 1:
            raise ValueError("correlation_window_seconds must be positive")

        self.detection_engine = detection_engine
        self.session_factory = session_factory
        self.correlation_window_seconds = correlation_window_seconds
        self._processing_lock = RLock()

    def process(self, events: list[SecurityEvent]) -> ProcessingResult:
        """Process normalized events using the backwards-compatible path."""

        return self._process(events)

    def process_collected(
        self,
        collected_events: list[CollectedEvent],
        *,
        checkpoint_callback: Callable[[Session], None] | None = None,
    ) -> ProcessingResult:
        """Persist evidence and optionally advance a checkpoint atomically."""

        events = [
            collected_event.security_event
            for collected_event in collected_events
        ]
        return self._process(
            events,
            collected_events=collected_events,
            checkpoint_callback=checkpoint_callback,
        )

    def _process(
        self,
        events: list[SecurityEvent],
        collected_events: list[CollectedEvent] | None = None,
        checkpoint_callback: Callable[[Session], None] | None = None,
    ) -> ProcessingResult:
        """Serialize processing around the shared detection engine state."""

        with self._processing_lock:
            return self._process_locked(
                events,
                collected_events=collected_events,
                checkpoint_callback=checkpoint_callback,
            )

    def _process_locked(
        self,
        events: list[SecurityEvent],
        collected_events: list[CollectedEvent] | None = None,
        checkpoint_callback: Callable[[Session], None] | None = None,
    ) -> ProcessingResult:
        """Process events and persist the batch in one database transaction."""

        state_snapshot = self.detection_engine.snapshot_state()

        try:
            with self.session_factory() as settings_session:
                rule_settings = {
                    setting.rule_id: setting
                    for setting in settings_session.scalars(
                        select(DetectionRuleSetting)
                    ).all()
                }

            active_rules = []
            historical_rule_configs = []

            for rule in self.detection_engine.rules:
                definition = DETECTION_RULES_BY_FUNCTION.get(rule)

                # Custom rules are not affected by built-in rule settings.
                if definition is None:
                    active_rules.append(rule)
                    continue

                setting = rule_settings.get(definition.rule_id)

                enabled = (
                    setting.enabled
                    if setting is not None
                    else definition.default_enabled
                )

                if not enabled:
                    continue

                # Rules without configurable parameters remain unchanged.
                if definition.default_threshold is None:
                    active_rules.append(rule)
                    continue

                threshold = (
                    setting.threshold
                    if setting is not None
                    and setting.threshold is not None
                    else definition.default_threshold
                )
                window_seconds = (
                    setting.window_seconds
                    if setting is not None
                    and setting.window_seconds is not None
                    else definition.default_window_seconds
                )

                configured_rule = partial(
                    rule,
                    threshold=threshold,
                    window_seconds=window_seconds,
                )

                if collected_events is not None:
                    historical_rule_configs.append(
                        (configured_rule, window_seconds)
                    )
                else:
                    active_rules.append(configured_rule)

            new_detections: list[Detection] = []
            resulting_incidents: dict[str, Incident] = {}

            with self.session_factory() as session:
                with session.begin():
                    # Raw and normalized event representations are committed
                    # atomically with detections, associations, and incidents.
                    new_event_ids = set()

                    if collected_events is not None:
                        for collected_event in collected_events:
                            record, created = save_event(
                                session,
                                collected_event,
                            )
                            if created:
                                new_event_ids.add(record.event_id)

                    rules_to_run = list(active_rules)

                    if (
                        collected_events is not None
                        and historical_rule_configs
                        and new_event_ids
                    ):
                        max_window = max(
                            window_seconds
                            for _, window_seconds
                            in historical_rule_configs
                        )

                        earliest_timestamp = min(
                            event.timestamp for event in events
                        )
                        latest_timestamp = max(
                            event.timestamp for event in events
                        )

                        historical_records = session.scalars(
                            select(EventRecord).where(
                                EventRecord.event_timestamp
                                >= earliest_timestamp - timedelta(
                                    seconds=max_window
                                ),
                                EventRecord.event_timestamp
                                <= latest_timestamp + timedelta(
                                    seconds=max_window
                                ),
                            )
                        ).all()

                        for record in historical_records:
                            verify_event_record_integrity(record)

                        historical_events = [
                            SecurityEvent.model_validate(
                                record.normalized_payload
                            )
                            for record in historical_records
                        ]

                        newly_ingested_ids = frozenset(new_event_ids)

                        for detector, _ in historical_rule_configs:
                            def historical_rule(
                                _current_events,
                                detector=detector,
                                context=historical_events,
                                new_ids=newly_ingested_ids,
                            ):
                                return [
                                    detection
                                    for detection in detector(context)
                                    if new_ids.intersection(
                                        detection.event_ids
                                    )
                                ]

                            rules_to_run.append(historical_rule)

                    detections = self.detection_engine.process(
                        events,
                        rules=rules_to_run,
                    )

                    for detection in detections:
                        detection_record, created = save_detection_if_absent(
                            session,
                            detection,
                        )

                        if collected_events is not None:
                            # Resolve every evidence ID, including events
                            # persisted by earlier collection batches.
                            link_detection_events(
                                session,
                                detection_record,
                                detection.event_ids,
                            )

                        if created:
                            new_detections.append(detection)

                    # Load every active incident, not just the first page
                    # returned by list_incidents().
                    active_incidents = session.scalars(
                        select(IncidentRecord)
                        .where(
                            IncidentRecord.status.in_(
                                ("open", "investigating")
                            )
                        )
                        .order_by(
                            IncidentRecord.created_at,
                            IncidentRecord.incident_id,
                        )
                    ).all()

                    ambiguous_detection_ids: set[str] = set()

                    for detection in new_detections:
                        matching_incidents = [
                            incident
                            for incident in active_incidents
                            if detection_matches_incident(
                                detection,
                                correlation_basis=incident.correlation_basis,
                                source_host=incident.source_host,
                                source_ip=incident.source_ip,
                                username=incident.username,
                                first_seen=incident.first_seen,
                                last_seen=incident.last_seen,
                                window_seconds=self.correlation_window_seconds,
                            )
                        ]

                        # Never attach evidence arbitrarily when more than
                        # one active incident satisfies the matching rules.
                        if len(matching_incidents) > 1:
                            ambiguous_detection_ids.add(
                                detection.detection_id
                            )
                            continue

                        if not matching_incidents:
                            continue

                        matched_incident = matching_incidents[0]

                        updated_record = enrich_incident(
                            session,
                            matched_incident.incident_id,
                            [detection.detection_id],
                        )

                        resulting_incidents[matched_incident.incident_id] = (
                            _incident_from_record(updated_record)
                        )

                    # Correlate unassigned detections across batches.
                    # The timestamp bounds are deliberately broad; the
                    # correlation engine applies the exact identity and
                    # time-window rules.
                    if new_detections:
                        earliest_new = min(
                            item.first_seen for item in new_detections
                        )
                        latest_new = max(
                            item.last_seen for item in new_detections
                        )
                        window = timedelta(
                            seconds=self.correlation_window_seconds
                        )

                        candidate_query = select(DetectionRecord).where(
                            ~DetectionRecord.incident_links.any(),
                            DetectionRecord.last_seen >= earliest_new - window,
                            DetectionRecord.first_seen <= latest_new + window,
                        )

                        if ambiguous_detection_ids:
                            candidate_query = candidate_query.where(
                                DetectionRecord.detection_id.notin_(
                                    ambiguous_detection_ids
                                )
                            )

                        unassigned_records = session.scalars(
                            candidate_query.order_by(
                                DetectionRecord.first_seen,
                                DetectionRecord.detection_id,
                            )
                        ).all()

                        correlation_candidates = []

                        for record in unassigned_records:
                            candidate = _detection_from_record(record)

                            matching_active_incidents = [
                                incident
                                for incident in active_incidents
                                if detection_matches_incident(
                                    candidate,
                                    correlation_basis=incident.correlation_basis,
                                    source_host=incident.source_host,
                                    source_ip=incident.source_ip,
                                    username=incident.username,
                                    first_seen=incident.first_seen,
                                    last_seen=incident.last_seen,
                                    window_seconds=self.correlation_window_seconds,
                                )
                            ]

                            # A unique historical match enriches the
                            # existing incident instead of creating a new one.
                            if len(matching_active_incidents) == 1:
                                matched_incident = matching_active_incidents[0]

                                updated_record = enrich_incident(
                                    session,
                                    matched_incident.incident_id,
                                    [candidate.detection_id],
                                )

                                resulting_incidents[
                                    matched_incident.incident_id
                                ] = _incident_from_record(updated_record)
                                continue

                            # Ambiguous historical matches must remain
                            # unassigned; never choose an incident arbitrarily.
                            if len(matching_active_incidents) > 1:
                                continue

                            correlation_candidates.append(candidate)

                        new_incidents = correlate_detections(
                            correlation_candidates,
                            window_seconds=self.correlation_window_seconds,
                        )
                    else:
                        new_incidents = []

                    for incident in new_incidents:
                        save_incident(session, incident)
                        resulting_incidents[incident.incident_id] = incident

                    # Checkpoint advancement belongs to this transaction:
                    # a failure here must roll back all batch persistence.
                    if checkpoint_callback is not None:
                        checkpoint_callback(session)

            return ProcessingResult(
                detections=new_detections,
                incidents=list(resulting_incidents.values()),
                events_processed=len(events),
            )

        except Exception:
            self.detection_engine.restore_state(state_snapshot)
            raise
