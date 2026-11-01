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
