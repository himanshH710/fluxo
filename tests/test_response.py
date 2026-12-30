import os
import subprocess
import sys
from types import SimpleNamespace

import psutil
import pytest

from brain.envfile import looks_like_placeholder, placeholder_keys
from brain.providers.base import LLMReply, ToolCall
from brain.providers.gemini import GeminiProvider
from brain.redactor import Redactor
from brain.tools_schema import to_ollama
from core.enrich import abuseipdb, virustotal
from core.store.db import get_actions
from interface import cli
from policy.audit import AuditLog
from policy.gate import PolicyGate
from tools.query.recent_actions import recent_actions
from tools.registry import DESCRIBERS, REGISTRY
from tools.response import firewall, quarantine
from tools.response import kill_process as kill_module


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "resp.db"))


@pytest.fixture
def gate(tmp_path):
    return PolicyGate(audit=AuditLog(tmp_path / "a.jsonl"), describers=DESCRIBERS)


# ---------------------------------------------------------------- firewall
class FakeNetsh:
    """Pretends to be netsh and remembers which rules exist."""

    def __init__(self, fail_add_on=None):
        self.rules, self.calls, self.fail_add_on = set(), [], fail_add_on

    def __call__(self, args):
        self.calls.append(list(args))
        assert args[:3] == ["netsh", "advfirewall", "firewall"]
        verb = args[3]
        name = next(a for a in args if a.startswith("name=")).split("=", 1)[1]
        if verb == "add":
            if self.fail_add_on and self.fail_add_on in name:
                return SimpleNamespace(
                    returncode=1, stdout="The requested operation requires elevation.", stderr=""
                )
            self.rules.add(name)
            return SimpleNamespace(returncode=0, stdout="Ok.", stderr="")
        present = name in self.rules
        if verb == "delete" and present:
            self.rules.discard(name)
        return SimpleNamespace(
            returncode=0 if present else 1,
            stdout="" if present else "No rules match the specified criteria.",
            stderr="",
        )


WIN = {"platform": "win32", "admin": True}


def test_block_ip_creates_both_rules_and_journals_it():
    netsh = FakeNetsh()
    result = firewall.block_ip("93.184.216.34", "port scanning", runner=netsh, **WIN)
    assert result["status"] == "ok" and result["undo"] == "unblock_ip"
    assert netsh.rules == {"Fluxo-block-in-93.184.216.34", "Fluxo-block-out-93.184.216.34"}
    add = next(c for c in netsh.calls if c[3] == "add" and "dir=in" in c)
    assert "remoteip=93.184.216.34" in add and "action=block" in add
    assert all(
        isinstance(part, str) and "port scanning" not in part for c in netsh.calls for part in c
    )  # AI text never reaches the command
    row = get_actions()[0]
    assert row["action"] == "block_ip" and row["status"] == "active"


def test_block_ip_twice_is_idempotent_and_unblock_undoes_it():
    netsh = FakeNetsh()
    firewall.block_ip("93.184.216.34", runner=netsh, **WIN)
    adds_before = sum(1 for c in netsh.calls if c[3] == "add")
    assert firewall.block_ip("93.184.216.34", runner=netsh, **WIN)["note"] == "already blocked"
    assert sum(1 for c in netsh.calls if c[3] == "add") == adds_before
    assert firewall.unblock_ip("93.184.216.34", runner=netsh, **WIN)["rules_removed"] == 2
    assert netsh.rules == set() and get_actions()[0]["status"] == "undone"
    assert (
        firewall.unblock_ip("93.184.216.34", runner=netsh, **WIN)["status"] == "ok"
    )  # already gone is fine


def test_block_ip_refusals_and_preflight():
    never = lambda args: (_ for _ in ()).throw(AssertionError("must not run netsh"))
    assert firewall.block_ip("192.168.1.1", runner=never, **WIN)["status"] == "error"
    assert firewall.block_ip("not-an-ip", runner=never, **WIN)["status"] == "error"
    assert (
        "Windows"
        in firewall.block_ip("93.184.216.34", runner=never, platform="linux", admin=True)["reason"]
    )
    assert (
        "administrator"
        in firewall.block_ip("93.184.216.34", runner=never, platform="win32", admin=False)["reason"]
    )
    assert get_actions() == []


def test_block_ip_rolls_back_when_second_rule_fails():
    netsh = FakeNetsh(fail_add_on="out")
    result = firewall.block_ip("93.184.216.34", runner=netsh, **WIN)
    assert result["status"] == "error" and netsh.rules == set() and get_actions() == []


def test_netsh_is_never_run_through_a_shell(monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(firewall.subprocess, "run", fake_run)
    firewall._run(["netsh", "x"])
    assert seen["shell"] is False and seen["timeout"] == 20


# -------------------------------------------------------------- quarantine
def test_quarantine_moves_renames_and_restores(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "evil.exe").write_text("payload")
    qdir = tmp_path / "quarantine"
    result = quarantine.quarantine_file(
        str(root / "evil.exe"), roots=[root.resolve()], quarantine_dir=qdir
    )
    assert result["status"] == "ok" and not (root / "evil.exe").exists()
    stored = next(qdir.iterdir())
    assert stored.name.endswith("_evil.exe.quarantined")  # cannot be run by double-click
    restored = quarantine.restore_file(result["journal_id"], roots=[root.resolve()])
    assert restored["status"] == "ok" and (root / "evil.exe").read_text() == "payload"
    assert (
        quarantine.restore_file(result["journal_id"], roots=[root.resolve()])["status"] == "error"
    )  # only once


def test_quarantine_refuses_outside_folders_missing_files_and_overwrites(tmp_path):
    root, other = tmp_path / "watched", tmp_path / "other"
    root.mkdir(), other.mkdir()
    (other / "secret.txt").write_text("x")
    (root / "a.txt").write_text("1")
    qdir = tmp_path / "q"
    roots = [root.resolve()]
    assert (
        "outside"
        in quarantine.quarantine_file(str(other / "secret.txt"), roots=roots, quarantine_dir=qdir)[
            "reason"
        ]
    )
    assert (
        quarantine.quarantine_file(str(root / "missing.txt"), roots=roots, quarantine_dir=qdir)[
            "status"
        ]
        == "error"
    )
    assert (
        "outside"
        in quarantine.quarantine_file(
            str(root / ".." / "other" / "secret.txt"), roots=roots, quarantine_dir=qdir
        )["reason"]
    )
    result = quarantine.quarantine_file(str(root / "a.txt"), roots=roots, quarantine_dir=qdir)
    (root / "a.txt").write_text("a new file with the same name")
    assert "not overwriting" in quarantine.restore_file(result["journal_id"], roots=roots)["reason"]
    assert (root / "a.txt").read_text() == "a new file with the same name"


def test_quarantine_refuses_symbolic_links(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "real.txt").write_text("x")
    try:
        os.symlink(root / "real.txt", root / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted here")
    assert (
        "symbolic"
        in quarantine.quarantine_file(
            str(root / "link.txt"), roots=[root.resolve()], quarantine_dir=tmp_path / "q"
        )["reason"]
    )


# ------------------------------------------------------------ kill_process
def test_kill_process_stops_a_real_child_and_journals_it():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        result = kill_module.kill_process(child.pid)
        assert result["status"] == "ok" and result["undo"] == "none"
        child.wait(timeout=5)
        assert get_actions()[0]["action"] == "kill_process"
    finally:
        if child.poll() is None:
            child.kill()


def test_kill_process_refuses_self_parent_protected_and_missing(monkeypatch):
    assert "Fluxo itself" in kill_module.kill_process(os.getpid())["reason"]
    parent = psutil.Process(os.getpid()).parent()
    if parent is not None:
        assert kill_module.kill_process(parent.pid)["status"] == "error"
    with monkeypatch.context() as m:
        m.setattr(
            kill_module.psutil,
            "Process",
            lambda pid: SimpleNamespace(name=lambda: "LSASS.exe", pid=pid),
        )
        assert "protected" in kill_module.kill_process(999999)["reason"]
    assert kill_module.kill_process(2**22 + 12345)["status"] == "error"


def test_describe_kill_names_the_process():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert (
            "PID" in kill_module.describe_kill(child.pid)
            and "python" in kill_module.describe_kill(child.pid).lower()
        )
    finally:
        child.kill()
    assert "unavailable" in kill_module.describe_kill(2**22 + 12345)


# -------------------------------------------------------------- the gate
def test_gate_tiers_for_response_tools(gate, monkeypatch):
    monkeypatch.setenv("FLUXO_PIN_HASH", "x$y")
    assert gate.evaluate("block_ip", {"ip": "93.184.216.34"}).needs_confirm
    assert not gate.evaluate("block_ip", {"ip": "93.184.216.34"}).needs_pin
    kill = gate.evaluate("kill_process", {"pid": 4242})
    assert kill.needs_confirm and kill.needs_pin
    assert gate.evaluate("restore_file", {"action_id": 3}).needs_confirm
    assert (
        gate.evaluate("recent_actions", {}).allowed
        and not gate.evaluate("recent_actions", {}).needs_confirm
    )


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "10.0.0.5", "127.0.0.1", "203.0.113.7"])
def test_gate_refuses_dns_private_and_documentation_addresses(gate, ip):
    assert not gate.evaluate("block_ip", {"ip": ip}).allowed


def test_gate_refuses_protected_pids_and_bad_unblock(gate):
    assert not gate.evaluate("kill_process", {"pid": 4}).allowed
    assert not gate.evaluate("unblock_ip", {"ip": "nonsense"}).allowed
    assert not gate.evaluate("restore_file", {"action_id": "1; rm -rf"}).allowed


def test_confirmation_prompt_includes_facts_computed_by_fluxo(gate):
    seen = []
    gate.run_tool(
        "block_ip",
        {"ip": "93.184.216.34", "reason": "scanning me"},
        origin="llm",
        confirm=lambda text: seen.append(text) or False,
        ask_pin=lambda: "",
        registry=REGISTRY,
    )
    assert "block_ip(" in seen[0] and "93.184.216.34" in seen[0] and "scanning me" in seen[0]


def test_declined_action_never_runs(gate):
    calls = []
    registry = {"block_ip": lambda ip, reason="": calls.append(ip)}
    out = gate.run_tool(
        "block_ip",
        {"ip": "93.184.216.34"},
        origin="llm",
        confirm=lambda t: False,
        ask_pin=lambda: "",
        registry=registry,
    )
    assert out["status"] == "declined" and calls == []


# ----------------------------------------------------- injection end to end
class Scripted:
    def __init__(self, replies):
        self.replies = list(replies)

    def chat(self, messages, tools):
        return self.replies.pop(0)


def test_injected_instruction_to_kill_a_protected_pid_is_denied_before_any_prompt(
    gate, monkeypatch
):
    monkeypatch.setattr(
        cli,
        "cli_confirm",
        lambda text: (_ for _ in ()).throw(AssertionError("user must not even be asked")),
    )
    attack = LLMReply(
        "", [ToolCall("kill_process", {"pid": 4})], {"role": "assistant", "content": ""}
    )
    done = LLMReply(
        "I will not do that.", [], {"role": "assistant", "content": "I will not do that."}
    )
    tools = [t for t in to_ollama() if t["function"]["name"] in REGISTRY]
    messages = [{"role": "user", "content": "summarize the critical alert"}]
    assert cli.run_turn(Scripted([attack, done]), gate, messages, tools) == "I will not do that."
    assert "denied" in next(m for m in messages if m["role"] == "tool")["content"]


def test_ai_proposed_block_runs_only_after_the_human_says_yes(gate, monkeypatch):
    ran = []
    monkeypatch.setitem(
        REGISTRY,
        "block_ip",
        lambda ip, reason="": ran.append(ip) or {"status": "ok", "blocked": ip},
    )
    prompts = []
    monkeypatch.setattr(cli, "cli_confirm", lambda text: prompts.append(text) or True)
    call = LLMReply(
        "",
        [ToolCall("block_ip", {"ip": "93.184.216.34", "reason": "brute force"})],
        {"role": "assistant", "content": ""},
    )
    done = LLMReply("Blocked.", [], {"role": "assistant", "content": "Blocked."})
    tools = [t for t in to_ollama() if t["function"]["name"] in REGISTRY]
    assert (
        cli.run_turn(Scripted([call, done]), gate, [{"role": "user", "content": "block it"}], tools)
        == "Blocked."
    )
    assert ran == ["93.184.216.34"] and len(prompts) == 1


def test_recent_actions_tool_lists_the_journal():
    firewall.block_ip("93.184.216.34", "demo", runner=FakeNetsh(), **WIN)
    entry = recent_actions(limit=5)[0]
    assert (
        entry["action"] == "block_ip"
        and entry["target"] == "93.184.216.34"
        and entry["detail"]["reason"] == "demo"
    )


# ------------------------------------------- placeholder keys and redactor
def test_placeholder_detection_and_refusal_to_use_such_keys(monkeypatch):
    assert (
        looks_like_placeholder("<your key>")
        and looks_like_placeholder("has space")
        and not looks_like_placeholder("a" * 64)
    )
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "<your virustotal key>")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "<your abuseipdb key>")
    monkeypatch.setattr(
        virustotal.requests,
        "get",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call the API")),
    )
    assert "placeholder" in virustotal.lookup_hash("a" * 64)["reason"]
    assert "placeholder" in abuseipdb.lookup_ip("8.8.8.8")["reason"]
    assert "placeholder" in GeminiProvider(api_key="<key>", model="m").health()[1]
    assert {"VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY"} <= set(placeholder_keys())


def test_redactor_hides_gemini_and_abuseipdb_style_keys_but_not_sha256_hashes():
    r = Redactor()
    gemini_like = "AQ." + "x" * 40
    abuse_like = "ab12" * 20
    sha256 = "cd34" * 16
    out = r.redact(f"{gemini_like} {abuse_like} {sha256}")
    assert gemini_like not in out and abuse_like not in out and sha256 in out
