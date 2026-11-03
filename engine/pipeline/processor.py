from dataclasses import dataclass

from engine.correlation.engine import correlate_detections
from engine.database.config import SessionLocal
from engine.database.repository import save_detection, save_incident
from engine.detectors.engine import DetectionEngine
from engine.models.detection import Detection
from engine.models.event import SecurityEvent
from engine.models.incident import Incident


@dataclass
class ProcessingResult:
    """Results produced by one event-processing batch."""

    detections: list[Detection]
    incidents: list[Incident]


class EventProcessor:
    """
    Coordinate detection, correlation, and database persistence.

    All database writes for a batch are committed in one transaction.
    Correlation currently considers detections from the current batch only.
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

    def process(self, events: list[SecurityEvent]) -> ProcessingResult:
        """Process and persist one batch of security events."""

        state_snapshot = self.detection_engine.snapshot_state()

        try:
            detections = self.detection_engine.process(events)

            with self.session_factory() as session:
                with session.begin():
                    for detection in detections:
                        save_detection(session, detection)

                    incidents = correlate_detections(
                        detections,
                        window_seconds=self.correlation_window_seconds,
                    )

                    for incident in incidents:
                        save_incident(session, incident)

            return ProcessingResult(
                detections=detections,
                incidents=incidents,
            )

        except Exception:
            self.detection_engine.restore_state(state_snapshot)
            raise
