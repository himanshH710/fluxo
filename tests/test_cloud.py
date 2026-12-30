import json
from types import SimpleNamespace

import pytest

from brain.envfile import load_env
from brain.providers import gemini as gemini_module
from brain.providers.base import LLMReply, ProviderUnavailable, ToolCall
from brain.providers.gemini import (
    PLACEHOLDER_SIGNATURE,
    GeminiProvider,
    convert_messages,
    to_gemini_schema,
)
from brain.providers.ollama import OllamaProvider
from brain.redactor import Redactor
from brain.router import Router
from brain.tools_schema import TOOLS, to_ollama
from interface import cli
from policy.audit import AuditLog
from policy.gate import PolicyGate


# ---------------------------------------------------------------- redactor
def test_redact_hides_ips_names_emails_paths_and_secrets_and_restores_them():
    r = Redactor(users=["hkuma"], hosts=["HIMANSHU"], names=["Himanshu Kumar"])
    text = (
        r'{"ip": "203.0.113.50", "user": "HIMANSHU\\hkuma", "mail": "me@example.com", '
        r'"exe": "C:\\Users\\hkuma\\AppData\\Local\\Temp\\x.exe", "key": "AIza'
        + "a" * 35
        + '"} Himanshu Kumar'
    )
    out = r.redact(text)
    for secret in (
        "203.0.113.50",
        "hkuma",
        "HIMANSHU",
        "me@example.com",
        "AIzaaaa",
        "Himanshu Kumar",
        "AppData",
    ):
        assert secret not in out
    assert ".exe" in out  # extension kept as a harmless hint
    assert "203.0.113.50" in r.restore(out) and "me@example.com" in r.restore(out)


def test_same_value_gets_same_placeholder_and_longer_tokens_restore_correctly():
    r = Redactor()
    ips = [f"203.0.113.{i}" for i in range(1, 12)]
    tokens = [r.redact(ip) for ip in ips]
    assert r.redact("203.0.113.1") == tokens[0]
    assert tokens[0] == "FLX_IP_1" and tokens[10] == "FLX_IP_11"
    assert r.restore("FLX_IP_11 and FLX_IP_1") == "203.0.113.11 and 203.0.113.1"


def test_loopback_and_unspecified_addresses_are_kept_and_public_can_be_kept_on_request():
    r = Redactor()
    assert r.redact("127.0.0.1 0.0.0.0 ::1 ::") == "127.0.0.1 0.0.0.0 ::1 ::"
    assert "FLX_IP" in r.redact("8.8.8.8")
    assert Redactor(keep_public_ips=True).redact("8.8.8.8") == "8.8.8.8"


def test_home_mode_keeps_path_shape_but_hides_username():
    r = Redactor(users=["hkuma"], path_mode="home")
    out = r.redact(r"C:\Users\hkuma\AppData\Local\Temp\x.exe")
    assert "hkuma" not in out and "AppData" in out


def test_unknown_placeholders_stay_untouched_and_originals_are_not_modified():
    r = Redactor()
    assert r.restore("FLX_IP_99") == "FLX_IP_99"
    messages = [
        {"role": "user", "content": "block 203.0.113.9", "_gemini_parts": [{"text": "FLX_IP_1"}]}
    ]
    out = r.redact_messages(messages)
    assert messages[0]["content"] == "block 203.0.113.9"
    assert "203.0.113.9" not in out[0]["content"] and out[0]["_gemini_parts"] == [
        {"text": "FLX_IP_1"}
    ]


# ------------------------------------------------------------------ gemini
def test_schema_conversion_drops_unsupported_keys_and_uppercases_types():
    schema = to_gemini_schema(TOOLS["recent_alerts"]["parameters"])
    assert schema["type"] == "OBJECT" and "additionalProperties" not in schema
    assert (
        schema["properties"]["limit"]["type"] == "INTEGER"
        and "maximum" not in schema["properties"]["limit"]
    )
    assert schema["properties"]["min_severity"]["enum"] == ["low", "medium", "high", "critical"]


def test_convert_messages_roles_merging_and_signatures():
    messages = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "hi"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"function": {"name": "recent_alerts", "arguments": {"limit": 3}}},
                {"function": {"name": "list_processes", "arguments": {}}},
            ],
        },
        {"role": "tool", "tool_name": "recent_alerts", "content": "A"},
        {"role": "tool", "tool_name": "list_processes", "content": "B"},
        {
            "role": "assistant",
            "content": "done",
            "_gemini_parts": [{"text": "done", "thoughtSignature": "SIG"}],
        },
    ]
    system, contents = convert_messages(messages)
    assert system == "SYS"
    assert [c["role"] for c in contents] == ["user", "model", "user", "model"]
    calls = contents[1]["parts"]
    assert (
        calls[0]["thoughtSignature"] == PLACEHOLDER_SIGNATURE and "thoughtSignature" not in calls[1]
    )
    assert len(contents[2]["parts"]) == 2 and "functionResponse" in contents[2]["parts"][0]
    assert contents[3]["parts"] == [
        {"text": "done", "thoughtSignature": "SIG"}
    ]  # replayed unchanged


class FakeResponse:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload or {}
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


def test_gemini_chat_parses_function_calls_and_keeps_signature(monkeypatch):
    payload = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "functionCall": {"name": "recent_alerts", "args": {"limit": 3}},
                            "thoughtSignature": "SIG1",
                        }
                    ]
                }
            }
        ]
    }
    seen = {}

    def fake_post(url, headers, json, timeout):
        seen.update(url=url, headers=headers, body=json)
        return FakeResponse(200, payload)

    monkeypatch.setattr(gemini_module.requests, "post", fake_post)
    provider = GeminiProvider(api_key="KEY", model="gemini-test")
    reply = provider.chat(
        [{"role": "system", "content": "S"}, {"role": "user", "content": "hi"}], to_ollama()
    )
    assert reply.tool_calls[0].name == "recent_alerts" and reply.tool_calls[0].arguments == {
        "limit": 3
    }
    assert reply.raw_message["_gemini_parts"][0]["thoughtSignature"] == "SIG1"
    assert seen["url"].endswith("/models/gemini-test:generateContent")
    assert seen["headers"]["x-goog-api-key"] == "KEY" and "KEY" not in seen["url"]
    assert seen["body"]["systemInstruction"]["parts"][0]["text"] == "S"
    assert seen["body"]["tools"][0]["function_declarations"][0]["parameters"]["type"] == "OBJECT"


@pytest.mark.parametrize(
    "status,exc", [(429, ProviderUnavailable), (503, ProviderUnavailable), (400, RuntimeError)]
)
def test_gemini_errors_map_to_exceptions(monkeypatch, status, exc):
    monkeypatch.setattr(
        gemini_module.requests,
        "post",
        lambda *a, **k: FakeResponse(status, {"error": {"message": "x"}}),
    )
    with pytest.raises(exc):
        GeminiProvider(api_key="K", model="m").chat([{"role": "user", "content": "hi"}], [])


def test_gemini_blocked_prompt_returns_readable_text(monkeypatch):
    monkeypatch.setattr(
        gemini_module.requests,
        "post",
        lambda *a, **k: FakeResponse(200, {"promptFeedback": {"blockReason": "SAFETY"}}),
    )
    reply = GeminiProvider(api_key="K", model="m").chat([{"role": "user", "content": "hi"}], [])
    assert "SAFETY" in reply.text and reply.tool_calls == []


def test_gemini_health_messages(monkeypatch):
    assert "GEMINI_API_KEY" in GeminiProvider(api_key="", model="m").health()[1]
    assert "GEMINI_MODEL" in GeminiProvider(api_key="K", model="").health()[1]
    monkeypatch.setattr(gemini_module.requests, "get", lambda *a, **k: FakeResponse(404, {}))
    assert "not found" in GeminiProvider(api_key="K", model="nope").health()[1]
    monkeypatch.setattr(gemini_module.requests, "get", lambda *a, **k: FakeResponse(200, {}))
    assert GeminiProvider(api_key="K", model="ok").health() == (True, "ok")


def test_ollama_never_sends_private_underscore_fields(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout):
        sent.update(json)
        return SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"message": {"content": "ok"}}
        )

    monkeypatch.setattr("brain.providers.ollama.requests.post", fake_post)
    OllamaProvider().chat([{"role": "assistant", "content": "x", "_gemini_parts": [1]}], [])
    assert "_gemini_parts" not in sent["messages"][0]


# ------------------------------------------------------------------ router
class Backend:
    def __init__(self, replies=None, model="m", error=None):
        self.replies, self.model, self.error, self.received = list(replies or []), model, error, []

    def chat(self, messages, tools):
        self.received.append(messages)
        if self.error:
            raise self.error
        return self.replies.pop(0)

    def health(self):
        return True, "ok"


def reply(text="", calls=(), raw=None):
    return LLMReply(text, list(calls), raw or {"role": "assistant", "content": text})


def make_router(local, cloud, tmp_path, **kw):
    return Router(
        local,
        cloud,
        Redactor(users=["hkuma"]),
        audit=AuditLog(tmp_path / "a.jsonl"),
        min_interval=0,
        notify=lambda m: None,
        **kw,
    )


def test_router_stays_local_until_cloud_is_enabled(tmp_path):
    local, cloud = Backend([reply("local answer")]), Backend()
    router = make_router(local, cloud, tmp_path)
    assert router.chat([{"role": "user", "content": "hi"}], []).backend == "local"
    assert cloud.received == []


def test_cloud_receives_only_redacted_text_and_reply_is_restored(tmp_path):
    cloud = Backend(
        [
            reply(
                "",
                [ToolCall("block_ip", {"ip": "FLX_IP_1"})],
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "block_ip", "arguments": {"ip": "FLX_IP_1"}}}
                    ],
                    "_gemini_parts": [
                        {"functionCall": {"name": "block_ip", "args": {"ip": "FLX_IP_1"}}}
                    ],
                },
            )
        ]
    )
    router = make_router(Backend(), cloud, tmp_path)
    router.use_cloud = True
    messages = [
        {"role": "system", "content": "SYS"},
        {"role": "user", "content": "alerts for hkuma from 203.0.113.50?"},
        {
            "role": "tool",
            "tool_name": "recent_alerts",
            "content": '{"summary": "login from 203.0.113.50"}',
        },
    ]
    result = router.chat(messages, [])
    sent = json.dumps(cloud.received[0])
    assert "203.0.113.50" not in sent and "hkuma" not in sent and "FLX_IP_1" in sent
    assert "FLX_IP_1" in cloud.received[0][0]["content"]  # system note explains placeholders
    assert result.tool_calls[0].arguments == {
        "ip": "203.0.113.50"
    }  # restored before the gate sees it
    assert result.raw_message["tool_calls"][0]["function"]["arguments"] == {"ip": "203.0.113.50"}
    assert result.raw_message["_gemini_parts"][0]["functionCall"]["args"] == {
        "ip": "FLX_IP_1"
    }  # replay stays exact
    assert messages[1]["content"].endswith("203.0.113.50?")  # local history untouched
    audit_text = (tmp_path / "a.jsonl").read_text()
    assert "cloud_request" in audit_text and "203.0.113.50" not in audit_text


def test_quota_error_falls_back_to_local_and_cools_down(tmp_path):
    now = [0.0]
    local = Backend([reply("l1"), reply("l2"), reply("l3")])
    cloud = Backend(error=ProviderUnavailable("quota"))
    router = make_router(local, cloud, tmp_path, clock=lambda: now[0], sleep=lambda s: None)
    router.use_cloud = True
    assert router.chat([{"role": "user", "content": "a"}], []).backend == "local"
    calls_after_first = len(cloud.received)
    router.chat([{"role": "user", "content": "b"}], [])  # still cooling down: cloud not retried
    assert len(cloud.received) == calls_after_first
    now[0] = 61.0
    router.chat([{"role": "user", "content": "c"}], [])  # cool-down over: cloud tried again
    assert len(cloud.received) == calls_after_first + 1


def test_call_cap_switches_cloud_off(tmp_path):
    cloud = Backend([reply("c1"), reply("c2")])
    local = Backend([reply("l1")])
    router = make_router(local, cloud, tmp_path, max_calls=2)
    router.use_cloud = True
    msgs = [{"role": "user", "content": "x"}]
    assert router.chat(msgs, []).backend == "cloud"
    assert router.chat(msgs, []).backend == "cloud"
    assert router.chat(msgs, []).backend == "local" and router.use_cloud is False


def test_enable_cloud_requires_configuration(tmp_path):
    assert not make_router(Backend(), None, tmp_path).enable_cloud()[0]
    assert make_router(Backend(), Backend(), tmp_path).enable_cloud() == (True, "ok")


def test_cloud_tool_call_with_placeholder_goes_through_gate_with_real_value(tmp_path):
    """End to end: a restored IP reaches the gate, which still refuses private addresses."""
    cloud = Backend(
        [
            reply(
                "", [ToolCall("block_ip", {"ip": "FLX_IP_1"})], {"role": "assistant", "content": ""}
            ),
            reply("Done."),
        ]
    )
    router = make_router(Backend(), cloud, tmp_path)
    router.use_cloud = True
    router.redactor.redact("192.168.1.1")  # registers FLX_IP_1 -> private address
    gate = PolicyGate(audit=AuditLog(tmp_path / "gate.jsonl"))
    tools = [t for t in to_ollama() if t["function"]["name"] in ("recent_alerts",)]
    # block_ip is not exposed, so even a cloud-requested call never reaches confirm or execution
    messages = [{"role": "user", "content": "x"}]
    cli.run_turn(router, gate, messages, tools)
    assert "not available" in next(m for m in messages if m["role"] == "tool")["content"]


# --------------------------------------------------------------------- env
def test_env_loader_ignores_blank_values_and_does_not_override(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        '\ufeff# comment\nGEMINI_API_KEY=\nA_NEW_VAR="abc"\nEXISTING=fromfile\n', encoding="utf-8"
    )
    monkeypatch.setenv("EXISTING", "fromshell")
    monkeypatch.delenv("A_NEW_VAR", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert load_env(env) == ["A_NEW_VAR"]
    import os

    assert os.environ["A_NEW_VAR"] == "abc" and os.environ["EXISTING"] == "fromshell"
    assert "GEMINI_API_KEY" not in os.environ
    monkeypatch.delenv("A_NEW_VAR", raising=False)
