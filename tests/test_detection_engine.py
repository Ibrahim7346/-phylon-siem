from engine.detectors.engine import DetectionEngine
from engine.detectors.brute_force import detect_brute_force
from tests.test_brute_force import make_failed_attempts


def test_engine_executes_registered_rule():
    engine = DetectionEngine(
        rules=[detect_brute_force]
    )

    detections = engine.process(make_failed_attempts())

    assert len(detections) == 1
    assert detections[0].rule_id == "PHY-AUTH-001"


def test_engine_suppresses_duplicate_detection():
    engine = DetectionEngine(
        rules=[detect_brute_force]
    )

    events = make_failed_attempts()

    first_result = engine.process(events)
    second_result = engine.process(events)

    assert len(first_result) == 1
    assert len(second_result) == 0


def test_engine_supports_rule_registration():
    engine = DetectionEngine()

    engine.register_rule(detect_brute_force)

    detections = engine.process(make_failed_attempts())

    assert len(detections) == 1


from datetime import datetime, timezone

from engine.models.detection import Detection
from engine.models.event import EventSeverity


def make_process_detection(
    event_ids=None,
    source_host="workstation-01",
):
    return Detection(
        rule_id="PHY-PROC-001",
        title="Suspicious Process Execution",
        description="A suspicious process was detected.",
        severity=EventSeverity.HIGH,
        source_host=source_host,
        process_name="suspicious.exe",
        event_category="process",
        event_action="process_started",
        first_seen=datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc),
        event_count=1,
        event_ids=event_ids or ["process-event-001"],
    )


def test_engine_suppresses_duplicate_process_detections():
    detection = make_process_detection()

    def process_rule(events):
        return [detection]

    engine = DetectionEngine(rules=[process_rule])

    assert len(engine.process([])) == 1
    assert len(engine.process([])) == 0


def test_engine_deduplicates_without_ip_or_username():
    first = make_process_detection()
    second = make_process_detection()

    def process_rule(events):
        return [first, second]

    engine = DetectionEngine(rules=[process_rule])

    detections = engine.process([])

    assert len(detections) == 1
    assert detections[0].source_ip is None
    assert detections[0].username is None


def test_engine_keeps_detections_with_different_evidence():
    first = make_process_detection(["event-001"])
    second = make_process_detection(["event-002"])

    def process_rule(events):
        return [first, second]

    engine = DetectionEngine(rules=[process_rule])

    detections = engine.process([])

    assert len(detections) == 2


def test_engine_distinguishes_different_source_hosts():
    first = make_process_detection(
        ["event-001"],
        source_host="workstation-01",
    )
    second = make_process_detection(
        ["event-001"],
        source_host="workstation-02",
    )

    def process_rule(events):
        return [first, second]

    engine = DetectionEngine(rules=[process_rule])

    detections = engine.process([])

    assert len(detections) == 2
