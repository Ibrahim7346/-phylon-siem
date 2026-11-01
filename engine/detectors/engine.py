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
        self.rules = rules or []
        self._seen_detections: set[tuple] = set()

    def register_rule(self, rule: DetectionRule) -> None:
        """Register an additional detection rule."""
        self.rules.append(rule)

    def process(
        self,
        events: list[SecurityEvent],
    ) -> list[Detection]:
        """Execute all registered rules against an event batch."""

        results = []

        for rule in self.rules:
            detections = rule(events)

            for detection in detections:
                fingerprint = (
                    detection.rule_id,
                    detection.source_ip,
                    detection.username,
                    tuple(sorted(detection.event_ids)),
                )

                if fingerprint in self._seen_detections:
                    continue

                self._seen_detections.add(fingerprint)
                results.append(detection)

        return results
