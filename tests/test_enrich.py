import hashlib

import pytest

from agent import run as agent_run
from brain.coerce import coerce_args
from brain.providers.base import LLMReply
from brain.textcalls import extract_text_tool_call
from brain.tools_schema import to_ollama
from core.detection.engine import DetectionEngine, load_rules
from core.enrich import abuseipdb, cache, virustotal
from core.enrich.hashing import sha256_file
from core.enrich.service import enrich_targets, summarize, usage
from interface import cli
from policy.audit import AuditLog
from policy.gate import PolicyGate
from tools.query.recent_alerts import recent_alerts
from tools.registry import REGISTRY


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "enrich.db"))
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "ABUSE-KEY")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "VT-KEY")


class Resp:
    def __init__(self, status=200, payload=None):
        self.status_code, self._payload = status, payload or {}

    def json(self):
        return self._payload


def abuse_payload(score=87):
    return {
        "data": {
            "abuseConfidenceScore": score,
            "totalReports": 12,
            "countryCode": "NL",
            "isp": "Example ISP",
            "lastReportedAt": "2026-12-01T10:00:00+00:00",
        }
    }


def vt_payload(malicious=12, total=70):
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": 0,
                    "harmless": total - malicious,
                    "undetected": 0,
                },
                "meaningful_name": "evil.exe",
                "type_description": "Win32 EXE",
            }
        }
    }


# ------------------------------------------------------------------- cache
def test_cache_ttl_and_call_counting():
    cache.put("k", {"a": 1})
    assert (
        cache.get("k", 60) == {"a": 1}
        and cache.get("k", -1) is None
        and cache.get("missing", 60) is None
    )
    cache.record_call("svc")
    cache.record_call("svc")
    assert (
        cache.calls_since("svc", 60) == 2
        and cache.calls_today("svc") == 2
        and cache.calls_today("other") == 0
    )


# --------------------------------------------------------------- AbuseIPDB
def test_private_and_invalid_ips_never_leave_the_machine(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network must not be used")

    monkeypatch.setattr(abuseipdb.requests, "get", boom)
    for ip in ("192.168.1.5", "127.0.0.1", "10.0.0.1", "203.0.113.50", "::1"):
        assert abuseipdb.lookup_ip(ip)["status"] == "skipped"
    assert abuseipdb.lookup_ip("not-an-ip")["status"] == "error"


def test_missing_key_is_reported_plainly(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY")
    assert abuseipdb.lookup_ip("8.8.8.8")["status"] == "unavailable"


def test_abuseipdb_success_is_cached_and_key_goes_in_header_only(monkeypatch):
    seen = []

    def fake_get(url, headers, params, timeout):
        seen.append((url, headers, params))
        return Resp(200, abuse_payload())

    monkeypatch.setattr(abuseipdb.requests, "get", fake_get)
    first = abuseipdb.lookup_ip("8.8.8.8")
    second = abuseipdb.lookup_ip("8.8.8.8")
    assert first["status"] == "ok" and first["abuse_score"] == 87 and first["cached"] is False
    assert second["cached"] is True and len(seen) == 1
    url, headers, params = seen[0]
    assert (
        headers["Key"] == "ABUSE-KEY" and "ABUSE-KEY" not in url and "ABUSE-KEY" not in str(params)
    )


@pytest.mark.parametrize("status,expected", [(429, "rate_limited"), (401, "error"), (500, "error")])
def test_abuseipdb_error_statuses(monkeypatch, status, expected):
    monkeypatch.setattr(abuseipdb.requests, "get", lambda *a, **k: Resp(status))
    assert abuseipdb.lookup_ip("8.8.4.4")["status"] == expected


def test_abuseipdb_daily_cap_stops_calls(monkeypatch):
    monkeypatch.setenv("ENRICH_ABUSEIPDB_DAILY_CAP", "1")
    monkeypatch.setattr(abuseipdb.requests, "get", lambda *a, **k: Resp(200, abuse_payload(0)))
    assert abuseipdb.lookup_ip("8.8.8.8")["status"] == "ok"

    def boom(*a, **k):
        raise AssertionError("cap should block the call")

    monkeypatch.setattr(abuseipdb.requests, "get", boom)
    assert abuseipdb.lookup_ip("1.1.1.1")["status"] == "rate_limited"


# -------------------------------------------------------------- VirusTotal
HASH = "a" * 64


def test_virustotal_verdicts_and_header(monkeypatch):
    seen = {}

    def fake_get(url, headers, timeout):
        seen.update(url=url, headers=headers)
        return Resp(200, vt_payload(malicious=12))

    monkeypatch.setattr(virustotal.requests, "get", fake_get)
    result = virustotal.lookup_hash(HASH.upper())
    assert (
        result["verdict"] == "likely malicious"
        and result["malicious"] == 12
        and result["engines_total"] == 70
    )
    assert seen["url"].endswith(HASH) and seen["headers"]["x-apikey"] == "VT-KEY"
    monkeypatch.setattr(
        virustotal.requests, "get", lambda *a, **k: Resp(200, vt_payload(malicious=0))
    )
    assert virustotal.lookup_hash("b" * 64)["verdict"] == "no detections"
    monkeypatch.setattr(
        virustotal.requests, "get", lambda *a, **k: Resp(200, vt_payload(malicious=2))
    )
    assert "suspicious" in virustotal.lookup_hash("c" * 64)["verdict"]


def test_virustotal_not_found_invalid_hash_and_rate_limits(monkeypatch):
    assert virustotal.lookup_hash("xyz")["status"] == "error"
    monkeypatch.setattr(virustotal.requests, "get", lambda *a, **k: Resp(404))
    assert virustotal.lookup_hash("d" * 64)["status"] == "not_found"
    assert virustotal.lookup_hash("d" * 64)["cached"] is True

    def boom(*a, **k):
        raise AssertionError("per-minute limit should block the call")

    monkeypatch.setattr(virustotal.requests, "get", boom)
    for _ in range(4):
        cache.record_call("virustotal")
    result = virustotal.lookup_hash("e" * 64)
    assert result["status"] == "rate_limited" and "4 lookups per minute" in result["reason"]


# ---------------------------------------------------------------- hashing
def test_sha256_file(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"hello")
    assert sha256_file(str(f)) == hashlib.sha256(b"hello").hexdigest()
    assert sha256_file(str(tmp_path / "missing")) is None and sha256_file(str(tmp_path)) is None


# ----------------------------------------------------- service + detection
def test_enrich_targets_for_ip_and_file(tmp_path, monkeypatch):
    f = tmp_path / "x.exe"
    f.write_bytes(b"data")
    # both modules share one `requests` module, so a single fake dispatches on the URL
    monkeypatch.setattr(
        abuseipdb.requests,
        "get",
        lambda url, **k: Resp(200, abuse_payload()) if "abuseipdb" in url else Resp(404),
    )
    results = enrich_targets(
        [
            {"kind": "ip", "value": "8.8.8.8"},
            {"kind": "file_hash", "value": str(f)},
            {"kind": "file_hash", "value": str(tmp_path / "gone.exe")},
        ]
    )
    assert [r["status"] for r in results] == ["ok", "not_found", "unavailable"]
    assert "87% abuse confidence" in summarize(results[0]) and "not known" in summarize(results[1])
    assert usage()["abuseipdb_today"] == 1


def ev(type_, data, ts=1000.0):
    return {"ts": ts, "type": type_, "host": "pc", "data": data}


def test_rules_attach_enrichment_targets():
    engine = DetectionEngine(load_rules())
    proc = engine.process(
        [
            ev(
                "process_start",
                {"pid": 1, "name": "x.exe", "exe": r"C:\Users\h\AppData\Local\Temp\x.exe"},
            )
        ]
    )
    assert proc[0]["enrich"] == [
        {"kind": "file_hash", "value": r"C:\Users\h\AppData\Local\Temp\x.exe"}
    ]
    fails = [
        ev("failed_logon", {"user": "admin", "ip": "8.8.8.8", "logon_type": "3"}, ts=i)
        for i in range(5)
    ]
    assert engine.process(fails)[0]["enrich"] == [{"kind": "ip", "value": "8.8.8.8"}]
    mass = [ev("file_modified", {"root": "/w", "path": f"f{i}"}, ts=2000 + i) for i in range(20)]
    assert engine.process(mass)[0]["enrich"] == []


def test_run_cycle_stores_enrichment_and_survives_enricher_failure(capsys):
    class OneAlertCollector:
        def poll(self):
            return [
                ev("failed_logon", {"user": "admin", "ip": "8.8.8.8", "logon_type": "3"}, ts=i)
                for i in range(5)
            ]

    fake = lambda targets: [
        {
            "kind": "ip",
            "target": "8.8.8.8",
            "status": "ok",
            "source": "AbuseIPDB",
            "abuse_score": 90,
        }
    ]
    agent_run.run_cycle([OneAlertCollector()], DetectionEngine(load_rules()), fake)
    stored = recent_alerts(limit=1)[0]
    assert stored["rule"] == "FAILED_LOGON_BURST" and stored["enrichment"][0]["abuse_score"] == 90

    def broken(targets):
        raise RuntimeError("boom")

    agent_run.run_cycle([OneAlertCollector()], DetectionEngine(load_rules()), broken)
    assert "enrichment failed" in capsys.readouterr().out
    assert len(recent_alerts(limit=5)) == 2  # alert kept even though enrichment failed


# ---------------------------------------------------------------- tools
def test_new_tools_are_registered_and_on_the_allowlist(tmp_path):
    assert {"check_ip", "check_hash"} <= set(REGISTRY)
    gate = PolicyGate(audit=AuditLog(tmp_path / "a.jsonl"))
    assert gate.evaluate("check_ip", {"ip": "8.8.8.8"}).allowed
    assert not gate.evaluate("check_ip", {"ip": "8.8.8.8", "extra": 1}).allowed
    assert not gate.evaluate("check_hash", {"sha256": "short"}).allowed


def test_check_ip_runs_through_the_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(abuseipdb.requests, "get", lambda *a, **k: Resp(200, abuse_payload()))
    gate = PolicyGate(audit=AuditLog(tmp_path / "a.jsonl"))
    out = gate.run_tool(
        "check_ip",
        {"ip": "8.8.8.8"},
        origin="llm",
        confirm=lambda m: False,
        ask_pin=lambda: "",
        registry=REGISTRY,
    )
    assert out["status"] == "ok" and out["result"]["abuse_score"] == 87


# ----------------------------------------------------- model-quirk fixes
def test_all_means_no_filter_for_optional_enum_but_required_args_are_untouched():
    assert coerce_args("recent_alerts", {"limit": 5, "min_severity": "all"}) == {"limit": 5}
    assert coerce_args("recent_alerts", {"min_severity": "ANY"}) == {}
    assert coerce_args("recent_alerts", {"min_severity": "high"}) == {"min_severity": "high"}
    assert coerce_args("recent_alerts", {"min_severity": "urgent"}) == {"min_severity": "urgent"}


EXPOSED = {"recent_alerts", "list_processes"}


@pytest.mark.parametrize(
    "text",
    [
        '{"name": "recent_alerts", "parameters": {"limit": 3}}',
        '```json\n{"name": "recent_alerts", "arguments": {"limit": 3}}\n```',
    ],
)
def test_text_tool_call_is_recovered_only_when_exact(text):
    call = extract_text_tool_call(text, EXPOSED)
    assert call.name == "recent_alerts" and call.arguments == {"limit": 3}


@pytest.mark.parametrize(
    "text",
    [
        "",
        'Here you go: {"name": "recent_alerts", "parameters": {}}',
        '{"name": "Get-Content", "parameters": {"path": "x"}}',
        '{"name": "recent_alerts", "parameters": {}, "extra": 1}',
        '{"name": "recent_alerts", "parameters": "no"}',
        "[1, 2]",
        "{broken",
    ],
)
def test_text_that_is_not_a_clean_tool_call_is_left_alone(text):
    assert extract_text_tool_call(text, EXPOSED) is None


class Scripted:
    def __init__(self, replies):
        self.replies = list(replies)

    def chat(self, messages, tools):
        return self.replies.pop(0)


def test_run_turn_executes_a_tool_call_written_as_text(tmp_path):
    gate = PolicyGate(audit=AuditLog(tmp_path / "a.jsonl"))
    text_call = LLMReply(
        '{"name": "recent_alerts", "parameters": {"limit": 3}}',
        [],
        {"role": "assistant", "content": ""},
    )
    done = LLMReply("No alerts.", [], {"role": "assistant", "content": "No alerts."})
    messages = [{"role": "user", "content": "alerts?"}]
    tools = [t for t in to_ollama() if t["function"]["name"] in REGISTRY]
    assert cli.run_turn(Scripted([text_call, done]), gate, messages, tools) == "No alerts."
    assert any(m["role"] == "tool" for m in messages)
    assistant = next(m for m in messages if m["role"] == "assistant")
    assert (
        assistant["content"] == ""
        and assistant["tool_calls"][0]["function"]["name"] == "recent_alerts"
    )
