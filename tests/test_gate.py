import json

import pytest

from policy import gate as gate_module
from policy.audit import AuditLog
from policy.gate import PolicyGate, make_pin_hash


@pytest.fixture
def gate(tmp_path):
    return PolicyGate(audit=AuditLog(tmp_path / "audit.jsonl"))


@pytest.fixture
def registry():
    calls = []

    def block_ip(ip, reason=""):
        calls.append(("block_ip", ip))
        return "blocked"

    def kill_process(pid):
        calls.append(("kill_process", pid))
        return "killed"

    def recent_alerts(limit=10, min_severity="low"):
        calls.append(("recent_alerts", limit))
        return []

    reg = {"block_ip": block_ip, "kill_process": kill_process, "recent_alerts": recent_alerts}
    reg["_calls"] = calls
    return reg


def run(gate, registry, tool, args, confirm=True, pin="1234"):
    tools = {k: v for k, v in registry.items() if k != "_calls"}
    return gate.run_tool(
        tool,
        args,
        origin="llm",
        confirm=lambda _msg: confirm,
        ask_pin=lambda: pin,
        registry=tools,
    )


def test_unknown_tool_denied(gate, registry):
    r = run(gate, registry, "format_disk", {})
    assert r["status"] == "denied"


def test_extra_arguments_denied(gate, registry):
    r = run(gate, registry, "recent_alerts", {"limit": 5, "shell": "rm -rf /"})
    assert r["status"] == "denied"


def test_read_tool_runs_without_confirmation(gate, registry):
    r = run(gate, registry, "recent_alerts", {"limit": 5}, confirm=False)
    assert r["status"] == "ok"


def test_private_ip_never_blocked(gate, registry):
    r = run(gate, registry, "block_ip", {"ip": "192.168.1.1"})
    assert r["status"] == "denied"
    assert ("block_ip", "192.168.1.1") not in registry["_calls"]


def test_reversible_needs_confirmation(gate, registry):
    r = run(gate, registry, "block_ip", {"ip": "93.184.216.34"}, confirm=False)
    assert r["status"] == "declined"
    assert registry["_calls"] == []

    r = run(gate, registry, "block_ip", {"ip": "93.184.216.34"}, confirm=True)
    assert r["status"] == "ok"


def test_disruptive_disabled_without_pin_configured(gate, registry, monkeypatch):
    monkeypatch.delenv("FLUXO_PIN_HASH", raising=False)
    r = run(gate, registry, "kill_process", {"pid": 4242})
    assert r["status"] == "denied"
    assert registry["_calls"] == []


def test_disruptive_with_correct_and_wrong_pin(gate, registry, monkeypatch):
    monkeypatch.setenv("FLUXO_PIN_HASH", make_pin_hash("1234"))
    r = run(gate, registry, "kill_process", {"pid": 4242}, pin="0000")
    assert r["status"] == "denied"
    r = run(gate, registry, "kill_process", {"pid": 4242}, pin="1234")
    assert r["status"] == "ok"


def test_pin_lockout_after_repeated_failures(gate, registry, monkeypatch):
    monkeypatch.setenv("FLUXO_PIN_HASH", make_pin_hash("1234"))
    for _ in range(gate_module.MAX_PIN_FAILURES):
        run(gate, registry, "kill_process", {"pid": 4242}, pin="0000")
    r = run(gate, registry, "kill_process", {"pid": 4242}, pin="1234")
    assert r["status"] == "denied"
    assert "locked" in r["reason"]


def test_quarantine_outside_allowed_folder_denied(gate, registry):
    r = run(gate, registry, "quarantine_file", {"path": "C:/Windows/System32/cmd.exe"})
    assert r["status"] == "denied"


def test_audit_chain_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.log("requested", tool="recent_alerts")
    log.log("executed", tool="recent_alerts")
    assert log.verify()

    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    record = json.loads(lines[0])
    record["tool"] = "something_else"
    lines[0] = json.dumps(record, sort_keys=True)
    (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n")
    assert not log.verify()
