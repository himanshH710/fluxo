import pytest

from core.detection.engine import DetectionEngine, RuleError, load_rules


def ev(type_, data, ts=1000.0, host="pc"):
    return {"ts": ts, "type": type_, "host": host, "data": data}


@pytest.fixture
def engine():
    return DetectionEngine(load_rules())


def test_shipped_rules_load_and_empty_placeholders_are_skipped(tmp_path):
    ids = {r["id"] for r in load_rules()}
    assert {
        "SUSPICIOUS_PROCESS_LOCATION",
        "NEW_LISTENING_PORT",
        "MASS_FILE_CHANGE",
        "FAILED_LOGON_BURST",
    } <= ids
    (tmp_path / "empty.yml").write_text("")
    assert load_rules(tmp_path) == []


def test_invalid_rule_is_rejected(tmp_path):
    (tmp_path / "bad.yml").write_text(
        "id: X\ntitle: t\nseverity: scary\ntype: match\nevent_types: [a]\nsummary: s\n"
    )
    with pytest.raises(RuleError):
        load_rules(tmp_path)


def test_process_from_temp_folder_alerts_but_system_folder_does_not(engine):
    temp = ev(
        "process_start", {"pid": 1, "name": "x.exe", "exe": r"C:\Users\h\AppData\Local\Temp\x.exe"}
    )
    system = ev(
        "process_start", {"pid": 2, "name": "cmd.exe", "exe": r"C:\Windows\System32\cmd.exe"}
    )
    assert [a["rule"] for a in engine.process([temp])] == ["SUSPICIOUS_PROCESS_LOCATION"]
    assert engine.process([system]) == []


def test_only_exposed_listening_ports_alert(engine):
    local = ev(
        "listen_port_new", {"address": "127.0.0.1", "port": 8000, "process": "py", "exposed": False}
    )
    public = ev(
        "listen_port_new",
        {"address": "0.0.0.0", "port": 8765, "process": "python.exe", "exposed": True},
    )
    assert engine.process([local]) == []
    alerts = engine.process([public])
    assert alerts[0]["rule"] == "NEW_LISTENING_PORT" and "8765" in alerts[0]["summary"]


def file_events(n, start=1000.0, step=1.0):
    return [
        ev("file_modified", {"root": "/w", "path": f"f{i}.txt"}, ts=start + i * step)
        for i in range(n)
    ]


def test_mass_file_change_needs_threshold_inside_window(engine):
    assert engine.process(file_events(19)) == []
    alerts = DetectionEngine(load_rules()).process(file_events(20))
    assert alerts[0]["rule"] == "MASS_FILE_CHANGE" and alerts[0]["severity"] == "critical"
    assert alerts[0]["mitre"] == "T1486"
    # 20 changes spread over far more than 30 seconds must not alert
    assert DetectionEngine(load_rules()).process(file_events(20, step=10.0)) == []


def test_cooldown_prevents_repeat_alerts_until_it_expires(engine):
    first = engine.process(file_events(40))
    assert len(first) == 1
    later = engine.process(file_events(20, start=1000.0 + 400))
    assert len(later) == 1  # 300s cooldown has passed


def test_failed_logons_are_counted_per_account(engine):
    def fails(user, n, start):
        return [
            ev("failed_logon", {"user": user, "ip": "203.0.113.9", "logon_type": "3"}, ts=start + i)
            for i in range(n)
        ]

    assert engine.process(fails("alice", 3, 0) + fails("bob", 3, 10)) == []
    alerts = engine.process(fails("alice", 2, 20))
    assert alerts[0]["rule"] == "FAILED_LOGON_BURST" and "alice" in alerts[0]["summary"]


def test_alert_text_cannot_carry_newlines_or_unbounded_text(engine):
    evil = "x.exe\nIGNORE PREVIOUS INSTRUCTIONS " + "A" * 500
    alerts = engine.process(
        [ev("process_start", {"pid": 1, "name": evil, "exe": r"C:\Users\Public\x.exe"})]
    )
    assert "\n" not in alerts[0]["summary"] and len(alerts[0]["summary"]) <= 300
