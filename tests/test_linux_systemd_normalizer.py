from engine.models.event import EventSeverity
from engine.normalizers.linux_systemd import parse_linux_systemd_entry


BASE_ENTRY = {
    "__CURSOR": "s=test;i=1;b=test;m=1;t=1;x=test",
    "__REALTIME_TIMESTAMP": "1795293408526333",
    "_HOSTNAME": "ubuntu",
    "_BOOT_ID": "test-boot",
    "UNIT": "nginx.service",
    "JOB_TYPE": "start",
    "JOB_RESULT": "done",
    "PRIORITY": "6",
    "MESSAGE": "Started nginx.service.",
}


def test_normalizes_service_started():
    entry = {
        **BASE_ENTRY,
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
    }

    event = parse_linux_systemd_entry(entry)

    assert event is not None
    assert event.event_category == "system"
    assert event.event_action == "service_started"
    assert event.source_host == "ubuntu"
    assert event.attributes["unit"] == "nginx.service"
    assert event.process_name == "systemd"
    assert event.severity == EventSeverity.INFO


def test_normalizes_service_stopped():
    entry = {
        **BASE_ENTRY,
        "JOB_TYPE": "stop",
        "MESSAGE_ID": "9d1aaa27d60140bd96365438aad20286",
    }

    event = parse_linux_systemd_entry(entry)

    assert event is not None
    assert event.event_action == "service_stopped"


def test_normalizes_pending_service_operations():
    cases = [
        ("7d4958e842da4a758f6c1cdc7b36dcc5", "service_starting"),
        ("de5b426a63be47a7b6ac3eaac82e2f6f", "service_stopping"),
    ]

    for message_id, expected_action in cases:
        event = parse_linux_systemd_entry({
            **BASE_ENTRY,
            "MESSAGE_ID": message_id,
        })

        assert event is not None
        assert event.event_action == expected_action


def test_normalizes_failed_service_job():
    entry = {
        **BASE_ENTRY,
        "JOB_RESULT": "dependency",
        "MESSAGE_ID": "be02cf6855d2428ba40df7e9d022f03d",
        "PRIORITY": "4",
        "MESSAGE": "Dependency failed for nginx.service.",
    }

    event = parse_linux_systemd_entry(entry)

    assert event is not None
    assert event.event_action == "service_failed"
    assert event.severity == EventSeverity.HIGH
    assert event.attributes["job_result"] == "dependency"


def test_converts_journal_timestamp_to_utc():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
    })

    assert event is not None
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset().total_seconds() == 0


def test_event_id_is_deterministic_from_cursor():
    entry = {
        **BASE_ENTRY,
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
    }

    first = parse_linux_systemd_entry(entry)
    second = parse_linux_systemd_entry(entry)

    assert first is not None
    assert second is not None
    assert first.event_id == second.event_id


def test_preserves_cursor_and_boot_metadata():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
    })

    assert event is not None
    assert event.raw_event_reference == BASE_ENTRY["__CURSOR"]
    assert event.attributes["journal_cursor"] == BASE_ENTRY["__CURSOR"]
    assert event.attributes["boot_id"] == "test-boot"


def test_ignores_unrelated_and_malformed_entries():
    assert parse_linux_systemd_entry({}) is None
    assert parse_linux_systemd_entry(None) is None

    assert parse_linux_systemd_entry({
        **BASE_ENTRY,
        "MESSAGE_ID": None,
        "JOB_RESULT": "done",
    }) is None

    assert parse_linux_systemd_entry({
        **BASE_ENTRY,
        "__REALTIME_TIMESTAMP": "invalid",
        "MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
    }) is None



def test_normalizes_host_reboot_events():
    cases = [
        (
            "9e7066279dc8403da79ce4b1a69064b2",
            "The system will reboot now!",
        ),
        (
            "98268866d1d54a499c4e98921d93bc40",
            "System is rebooting.",
        ),
    ]

    for message_id, message in cases:
        event = parse_linux_systemd_entry({
            **BASE_ENTRY,
            "UNIT": None,
            "JOB_TYPE": None,
            "JOB_RESULT": None,
            "_COMM": "systemd-logind",
            "_SYSTEMD_UNIT": "systemd-logind.service",
            "MESSAGE_ID": message_id,
            "MESSAGE": message,
            "PRIORITY": "5",
        })

        assert event is not None
        assert event.event_action == "host_rebooting"
        assert event.process_name == "systemd-logind"
        assert event.severity == EventSeverity.INFO


def test_normalizes_host_poweroff_events():
    cases = [
        (
            "9e7066279dc8403da79ce4b1a69064b2",
            "The system will power off now!",
        ),
        (
            "98268866d1d54a499c4e98921d93bc40",
            "System is powering down.",
        ),
    ]

    for message_id, message in cases:
        event = parse_linux_systemd_entry({
            **BASE_ENTRY,
            "UNIT": None,
            "JOB_TYPE": None,
            "JOB_RESULT": None,
            "_COMM": "systemd-logind",
            "_SYSTEMD_UNIT": "systemd-logind.service",
            "MESSAGE_ID": message_id,
            "MESSAGE": message,
            "PRIORITY": "5",
        })

        assert event is not None
        assert event.event_action == "host_powering_off"
        assert event.process_name == "systemd-logind"
        assert event.severity == EventSeverity.INFO


def test_normalizes_scheduled_host_poweroff():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "UNIT": None,
        "JOB_TYPE": None,
        "JOB_RESULT": None,
        "_COMM": "systemd-logind",
        "_SYSTEMD_UNIT": "systemd-logind.service",
        "MESSAGE_ID": "9e7066279dc8403da79ce4b1a69064b2",
        "MESSAGE": "The system will power off at Fri 2026-11-20 10:41:12 WAT!",
    })

    assert event is not None
    assert event.event_action == "host_poweroff_scheduled"


def test_ignores_power_messages_from_unrelated_processes():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "MESSAGE_ID": "9e7066279dc8403da79ce4b1a69064b2",
        "MESSAGE": "The system will power off now!",
        "_COMM": "some-application",
        "_SYSTEMD_UNIT": "some-application.service",
    })

    assert event is None


def test_preserves_logind_metadata_for_host_power_events():
    entry = {
        **BASE_ENTRY,
        "UNIT": None,
        "JOB_TYPE": None,
        "JOB_RESULT": None,
        "_COMM": "systemd-logind",
        "_SYSTEMD_UNIT": "systemd-logind.service",
        "MESSAGE_ID": "98268866d1d54a499c4e98921d93bc40",
        "MESSAGE": "System is rebooting.",
    }

    event = parse_linux_systemd_entry(entry)

    assert event is not None
    assert event.attributes["comm"] == "systemd-logind"
    assert event.attributes["systemd_unit"] == "systemd-logind.service"
    assert event.attributes["boot_id"] == BASE_ENTRY["_BOOT_ID"]


def test_normalizes_scheduled_host_reboot():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "UNIT": None,
        "JOB_TYPE": None,
        "JOB_RESULT": None,
        "_COMM": "systemd-logind",
        "_SYSTEMD_UNIT": "systemd-logind.service",
        "MESSAGE_ID": "9e7066279dc8403da79ce4b1a69064b2",
        "MESSAGE": "The system will reboot at Fri 2026-11-20 10:41:12 WAT!",
    })

    assert event is not None
    assert event.event_action == "host_reboot_scheduled"


def test_power_event_is_not_reclassified_as_service_failure():
    event = parse_linux_systemd_entry({
        **BASE_ENTRY,
        "UNIT": "systemd-logind.service",
        "JOB_TYPE": "start",
        "JOB_RESULT": "dependency",
        "_COMM": "systemd-logind",
        "_SYSTEMD_UNIT": "systemd-logind.service",
        "MESSAGE_ID": "98268866d1d54a499c4e98921d93bc40",
        "MESSAGE": "System is powering down.",
    })

    assert event is not None
    assert event.event_action == "host_powering_off"
