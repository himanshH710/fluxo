from types import SimpleNamespace

import pytest

from agent import run as agent_run
from agent.collectors import network as network_module
from agent.collectors import processes as processes_module
from agent.collectors.auth_logs import FailedLogonCollector, parse_failed_logons
from agent.fim import FileWatcher
from core.detection.engine import DetectionEngine, load_rules
from tools.query.recent_alerts import recent_alerts


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "agent.db"))


# ------------------------------------------------------------ file watcher
def test_file_watcher_reports_create_modify_delete_but_not_baseline(tmp_path):
    (tmp_path / "old.txt").write_text("existing")
    watcher = FileWatcher(tmp_path, "pc")
    assert watcher.poll() == []  # baseline
    assert watcher.poll() == []  # nothing changed

    (tmp_path / "new.txt").write_text("hello")
    assert [e["type"] for e in watcher.poll()] == ["file_created"]

    (tmp_path / "new.txt").write_text("hello world, changed")
    events = watcher.poll()
    assert [e["type"] for e in events] == ["file_modified"]
    assert events[0]["data"]["old_sha256"] != events[0]["data"]["sha256"]

    (tmp_path / "new.txt").unlink()
    assert [e["type"] for e in watcher.poll()] == ["file_deleted"]


# --------------------------------------------------------------- processes
def test_process_collector_reports_only_new_processes(monkeypatch):
    def fake(pids):
        return lambda attrs: [
            SimpleNamespace(
                info={
                    "pid": p,
                    "name": f"p{p}.exe",
                    "exe": f"C:/p{p}.exe",
                    "username": "u",
                    "create_time": float(p),
                }
            )
            for p in pids
        ]

    collector = processes_module.ProcessCollector("pc")
    monkeypatch.setattr(processes_module.psutil, "process_iter", fake([1, 2]))
    assert collector.poll() == []  # baseline
    monkeypatch.setattr(processes_module.psutil, "process_iter", fake([1, 2, 3]))
    events = collector.poll()
    assert [e["data"]["pid"] for e in events] == [3]
    assert "cmdline" not in events[0]["data"]


# ----------------------------------------------------------- listen ports
def test_listen_port_collector_flags_new_exposed_port(monkeypatch):
    def conns(ports):
        return lambda kind="inet": [
            SimpleNamespace(status="LISTEN", laddr=SimpleNamespace(ip=ip, port=port), pid=None)
            for ip, port in ports
        ]

    collector = network_module.ListenPortCollector("pc")
    monkeypatch.setattr(network_module.psutil, "net_connections", conns([("127.0.0.1", 5000)]))
    assert collector.poll() == []
    monkeypatch.setattr(
        network_module.psutil, "net_connections", conns([("127.0.0.1", 5000), ("0.0.0.0", 8765)])
    )
    events = collector.poll()
    assert events[0]["data"]["port"] == 8765 and events[0]["data"]["exposed"] is True


# ------------------------------------------------------------- auth logs
SAMPLE = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><TimeCreated SystemTime='2026-12-11T10:00:0{s}.1234567Z'/></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>203.0.113.9</Data><Data Name='LogonType'>3</Data></EventData></Event>"""


def test_parse_failed_logons_reads_wevtutil_xml():
    entries = parse_failed_logons(SAMPLE.format(s=2) + SAMPLE.format(s=1))
    assert [e["user"] for e in entries] == ["admin", "admin"]
    assert entries[0]["ts"] < entries[1]["ts"] and entries[0]["ip"] == "203.0.113.9"


def test_failed_logon_collector_baseline_then_new_and_graceful_failure():
    outputs = [SAMPLE.format(s=1), SAMPLE.format(s=1) + SAMPLE.format(s=2)]
    runner = lambda: SimpleNamespace(returncode=0, stdout=outputs.pop(0), stderr="")
    collector = FailedLogonCollector("pc", runner=runner)
    assert collector.poll() == []
    events = collector.poll()
    assert len(events) == 1 and events[0]["type"] == "failed_logon"

    denied = FailedLogonCollector(
        "pc", runner=lambda: SimpleNamespace(returncode=5, stdout="", stderr="denied")
    )
    assert denied.poll() == []


# ------------------------------------------------------------ end to end
def test_run_cycle_stores_alert_that_the_assistant_tool_can_read(tmp_path):
    for i in range(25):
        (tmp_path / f"f{i}.txt").write_text("original")
    watcher = FileWatcher(tmp_path, "pc")
    engine = DetectionEngine(load_rules())
    agent_run.run_cycle([watcher], engine)  # baseline
    for i in range(25):
        (tmp_path / f"f{i}.txt").write_text("encrypted contents, now longer")
    events, alerts = agent_run.run_cycle([watcher], engine)
    assert len(events) == 25 and [a["rule"] for a in alerts] == ["MASS_FILE_CHANGE"]
    stored = recent_alerts(limit=5)
    assert (
        stored[0]["rule"] == "MASS_FILE_CHANGE"
        and stored[0]["mitre"] == "T1486"
        and stored[0]["tactic"] == "impact"
    )


def test_broken_collector_does_not_stop_the_agent(capsys):
    class Broken:
        def poll(self):
            raise RuntimeError("boom")

    events, alerts = agent_run.run_cycle([Broken()], DetectionEngine(load_rules()))
    assert events == [] and alerts == []
    assert "boom" in capsys.readouterr().out
