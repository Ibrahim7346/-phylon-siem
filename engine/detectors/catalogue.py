"""Central catalogue of PHYLON's built-in detection rules."""

from dataclasses import dataclass
from typing import Callable

from engine.models.detection import Detection
from engine.models.event import SecurityEvent

from engine.detectors.brute_force import detect_brute_force
from engine.detectors.sudo_authentication import (
    detect_sudo_authentication_failures,
)
from engine.detectors.windows_log_clearing import (
    detect_windows_log_clearing,
)


DetectionRule = Callable[
    [list[SecurityEvent]],
    list[Detection],
]


@dataclass(frozen=True)
class DetectionRuleDefinition:
    rule_id: str
    name: str
    description: str
    data_source: str
    detector: DetectionRule
    default_enabled: bool = True
    default_threshold: int | None = None
    default_window_seconds: int | None = None


DETECTION_RULES = (
    DetectionRuleDefinition(
        rule_id="PHY-AUTH-001",
        name="Repeated Failed Authentication",
        description=(
            "Detects repeated failed login attempts grouped by source IP "
            "and username within a time window."
        ),
        data_source="Authentication events",
        detector=detect_brute_force,
        default_threshold=5,
        default_window_seconds=300,
    ),
    DetectionRuleDefinition(
        rule_id="PHY-LINUX-SUDO-001",
        name="Repeated Sudo Authentication Failures",
        description=(
            "Detects repeated failed sudo authentication attempts grouped "
            "by source host and username."
        ),
        data_source="Linux privilege events",
        detector=detect_sudo_authentication_failures,
        default_threshold=5,
        default_window_seconds=300,
    ),
    DetectionRuleDefinition(
        rule_id="PHY-WIN-LOG-001",
        name="Windows Event Log Cleared",
        description=(
            "Detects Windows Security or System event log clearing activity."
        ),
        data_source="Windows security events",
        detector=detect_windows_log_clearing,
    ),
)

DETECTION_RULES_BY_ID = {
    rule.rule_id: rule for rule in DETECTION_RULES
}

DETECTION_RULES_BY_FUNCTION = {
    rule.detector: rule for rule in DETECTION_RULES
}
