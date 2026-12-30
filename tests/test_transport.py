import json
import time

import pytest
import requests
from fastapi.testclient import TestClient

from agent import run as agent_run
from agent.transport import Transport
from core.store.db import get_alerts
from server import auth
from server.app import ServerConfig, create_app

HOST_NAME = "PC-LAB"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "t.db"))
    return tmp_path


def server(env, **config):
    config.setdefault("audit_path", env / "audit.jsonl")
    return TestClient(create_app(ServerConfig(**config)), raise_server_exceptions=False)


def token(scopes=("ingest",), host=HOST_NAME):
    return auth.register_agent("lab", host, scopes)[1]


def transport(env, session, tok, **kw):
    warnings = []
    kw.setdefault("clock", lambda: 0.0)
    t = Transport(
        "http://testserver",
        tok,
        env / "spool.jsonl",
        session=session,
        allow_insecure=True,
        warn=warnings.append,
        **kw,
    )
    return t, warnings


def events(n, host=HOST_NAME, start=None):
    start = start or time.time() - 60
    return [
        {
            "ts": start + i * 0.1,
            "type": "file_modified",
            "host": host,
            "data": {"root": "/w", "path": f"f{i}.txt", "sha256": None},
        }
        for i in range(n)
    ]


class Recording:
    """Wraps a session: counts POSTs and can be switched to fail like a dead network."""

    def __init__(self, inner):
        self.inner, self.posts, self.down = inner, [], False

    def post(self, url, **kw):
        self.posts.append(len(kw["json"]["events"]))
        if self.down:
            raise requests.ConnectionError("network down")
        return self.inner.post(url, **kw)


# --------------------------------------------------------------- happy path
def test_events_travel_from_the_agent_to_alerts_on_the_server(env):
    t, _ = transport(env, server(env), token())
    t.enqueue(events(25))
    assert t.pending() == 25
    result = t.flush()
    assert result == {"status": "ok", "sent": 25, "rejected": 0, "pending": 0}
    assert [a["rule"] for a in get_alerts()] == ["MASS_FILE_CHANGE"]
    assert t.spool.read_text() == ""


def test_large_backlogs_go_out_in_batches_in_order(env):
    session = Recording(server(env))
    t, _ = transport(env, session, token(), batch_size=10)
    t.enqueue(events(25))
    assert t.flush()["sent"] == 25 and session.posts == [10, 10, 5]


# ------------------------------------------------------------- reliability
def test_nothing_is_lost_while_the_server_is_unreachable(env):
    session, now = Recording(server(env)), [0.0]
    t, _ = transport(env, session, token(), clock=lambda: now[0])
    session.down = True
    t.enqueue(events(25))
    first = t.flush()
    assert first["status"] == "offline" and first["pending"] == 25 and t.pending() == 25
    attempts = len(session.posts)
    assert (
        t.flush()["status"] == "backoff" and len(session.posts) == attempts
    )  # waits instead of hammering the server
    t.enqueue(events(5, start=time.time() - 30))  # more events pile up meanwhile
    now[0] = 100.0
    session.down = False
    result = t.flush()
    assert result["status"] == "ok" and result["sent"] == 30 and t.pending() == 0
    assert len(get_alerts()) >= 1


def test_backoff_grows_and_is_capped(env):
    now = [0.0]
    session = Recording(server(env))
    session.down = True
    t, _ = transport(env, session, token(), clock=lambda: now[0])
    t.enqueue(events(1))
    waits = []
    for _ in range(9):
        before = now[0]
        t.flush()
        waits.append(t._next_attempt - before)
        now[0] = t._next_attempt
    assert waits[:4] == [1.0, 2.0, 4.0, 8.0] and max(waits) == 60.0


def test_a_rejected_token_keeps_the_events_and_warns_once(env):
    t, warnings = transport(env, server(env), "fx_not_a_real_token")
    t.enqueue(events(3))
    assert t.flush()["status"] == "auth_failed" and t.pending() == 3 and t.auth_failed
    t._next_attempt = 0.0
    assert t.flush()["status"] == "auth_failed"
    assert len([w for w in warnings if "refused the token" in w]) == 1


def test_a_revoked_token_recovers_when_a_new_one_is_used(env):
    client = server(env)
    agent_id, old = auth.register_agent("lab", HOST_NAME, ("ingest",))
    from core.store import db

    db.revoke_agent(agent_id)
    t, _ = transport(env, client, old)
    t.enqueue(events(3))
    assert t.flush()["status"] == "auth_failed"
    fixed, _ = transport(env, client, token())  # same spool file, valid token
    assert fixed.flush() == {"status": "ok", "sent": 3, "rejected": 0, "pending": 0}


def test_rate_limit_responses_are_honoured(env):
    now = [0.0]
    client = server(env, requests_per_minute=1, clock=lambda: now[0])
    t, _ = transport(env, client, token(), batch_size=2, clock=lambda: now[0])
    t.enqueue(events(4))
    first = t.flush()
    assert first["status"] == "backoff" and first["sent"] == 2 and t.pending() == 2
    assert t._next_attempt >= 59  # waits for the Retry-After hint
    now[0] = 61.0
    assert t.flush()["sent"] == 2


def test_batches_the_server_finds_too_big_are_halved(env):
    session = Recording(server(env, max_events=5))
    t, _ = transport(env, session, token(), batch_size=20)
    t.enqueue(events(12))
    assert t.flush()["sent"] == 12 and t.batch_size <= 5 and t.pending() == 0


def test_events_the_server_rejects_are_removed_so_they_cannot_block_the_queue(env):
    t, warnings = transport(env, server(env), token(host="SOME-OTHER-PC"))
    t.enqueue(events(3))
    result = t.flush()
    assert result["status"] == "ok" and result["rejected"] == 3 and t.pending() == 0
    assert any("host does not match" in w for w in warnings)


# -------------------------------------------------------------------- spool
def test_a_full_spool_drops_the_oldest_events_and_says_so_once(env):
    t, warnings = transport(env, server(env), token(), max_spool=5)
    t.enqueue(events(8))
    t.enqueue(events(3))
    assert t.pending() == 5 and len([w for w in warnings if "spool is full" in w]) == 1


def test_a_corrupt_spool_line_does_not_stop_delivery(env):
    t, _ = transport(env, server(env), token())
    t.enqueue(events(2))
    t.spool.write_text("{broken json\n" + t.spool.read_text())
    assert t.flush()["sent"] == 2 and t.pending() == 0


def test_events_that_cannot_be_converted_are_skipped_with_a_warning(env):
    t, warnings = transport(env, server(env), token())
    t.enqueue(
        [{"ts": time.time(), "type": "not_a_real_event", "host": HOST_NAME, "data": {}}] + events(1)
    )
    assert t.pending() == 1 and any("cannot be sent" in w for w in warnings)


# ----------------------------------------------------------------- security
@pytest.mark.parametrize(
    "url,ok",
    [
        ("http://127.0.0.1:8000", True),
        ("http://localhost:8000", True),
        ("http://[::1]:8000", True),
        ("https://fluxo.example.com", True),
        ("http://192.168.1.20:8000", False),
        ("http://fluxo.example.com", False),
    ],
)
def test_plain_http_is_only_allowed_to_this_machine(env, url, ok):
    if ok:
        Transport(url, "fx_x", env / "s.jsonl")
    else:
        with pytest.raises(ValueError, match="plain HTTP"):
            Transport(url, "fx_x", env / "s.jsonl")
        Transport(url, "fx_x", env / "s.jsonl", allow_insecure=True)  # the lab escape hatch


@pytest.mark.parametrize("url,token", [("ftp://x", "t"), ("not a url", "t"), ("https://x", "")])
def test_bad_settings_are_refused(env, url, token):
    with pytest.raises(ValueError):
        Transport(url, token, env / "s.jsonl")


def test_the_token_is_only_ever_in_the_authorization_header(env, capsys):
    tok = token()
    session = Recording(server(env))
    seen = {}
    original = session.inner.post

    def spy(url, **kw):
        seen.update(url=url, body=json.dumps(kw["json"]), headers=kw["headers"])
        return original(url, **kw)

    session.inner.post = spy
    t, warnings = transport(env, session, tok)
    t.enqueue(events(2))
    t.flush()
    assert seen["headers"]["Authorization"] == f"Bearer {tok}"
    assert tok not in seen["url"] and tok not in seen["body"] and tok not in t.spool.read_text()
    assert tok not in capsys.readouterr().out and all(tok not in w for w in warnings)


# -------------------------------------------------------------- agent wiring
def test_remote_cycle_sends_what_the_collectors_found(env):
    class Collector:
        def poll(self):
            return events(25)

    class Broken:
        def poll(self):
            raise RuntimeError("boom")

    t, _ = transport(env, server(env), token())
    found, result = agent_run.run_cycle_remote([Broken(), Collector()], t)
    assert len(found) == 25 and result["sent"] == 25 and len(get_alerts()) == 1
