import hashlib
import json
from collections.abc import Callable

from engine.models.detection import Detection
from engine.models.event import SecurityEvent


DetectionRule = Callable[
    [list[SecurityEvent]],
    list[Detection],
]


class DetectionEngine:
    """
    PHYLON's central detection controller.

    Executes registered detection rules and suppresses
    duplicate results generated from identical evidence.
    """

    def __init__(self, rules: list[DetectionRule] | None = None):
        self.rules = list(rules) if rules is not None else []
        self._seen_detections: set[tuple] = set()

    def snapshot_state(self) -> set[tuple]:
        """Return a copy of the current deduplication state."""
        return self._seen_detections.copy()

    def restore_state(self, snapshot: set[tuple]) -> None:
        """Restore deduplication state after a failed transaction."""
        self._seen_detections = snapshot.copy()

    def register_rule(self, rule: DetectionRule) -> None:
        """Register an additional detection rule."""
        self.rules.append(rule)

    @staticmethod
    def _fingerprint(detection: Detection) -> tuple:
        """Build a fingerprint from detection context and evidence."""

        return (
            detection.rule_id,
            detection.source_host,
            detection.source_ip,
            detection.destination_ip,
            detection.username,
            detection.process_name,
            detection.event_category,
            detection.event_action,
            tuple(sorted(detection.event_ids)),
        )

    @staticmethod
    def _deterministic_detection_id(fingerprint: tuple) -> str:
        """Generate a stable detection ID from its fingerprint."""

        serialized = json.dumps(
            fingerprint,
            separators=(",", ":"),
        ).encode("utf-8")

        digest = hashlib.sha256(serialized).hexdigest()
        return f"det-{digest}"

    def process(
        self,
        events: list[SecurityEvent],
        *,
        rules: list[DetectionRule] | None = None,
    ) -> list[Detection]:
        """Execute selected rules, or all registered rules by default."""

        results = []
        active_rules = self.rules if rules is None else rules

        for rule in active_rules:
            detections = rule(events)

            for detection in detections:
                fingerprint = self._fingerprint(detection)

                if fingerprint in self._seen_detections:
                    continue

                self._seen_detections.add(fingerprint)

                results.append(
                    detection.model_copy(
                        update={
                            "detection_id": (
                                self._deterministic_detection_id(
                                    fingerprint
                                )
                            )
                        }
                    )
                )

        return results
