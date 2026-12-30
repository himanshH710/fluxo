import json

import pytest
from fastapi.testclient import TestClient

from core.store import db
from policy.audit import AuditLog
from server import admin, auth
from server import run as server_run
from server.app import ServerConfig, create_app


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "admin.db"))
    monkeypatch.setenv("FLUXO_SERVER_AUDIT", str(tmp_path / "server_audit.jsonl"))
    monkeypatch.setattr(admin, "load_env", list)
    return tmp_path


def token_from(output: str) -> str:
    return next(line.strip() for line in output.splitlines() if line.strip().startswith("fx_"))


def test_create_list_and_revoke_an_agent(env, capsys):
    assert (
        admin.main(
            ["create-agent", "--name", "lab-pc", "--host", "PC-LAB", "--scopes", "ingest,read"]
        )
        == 0
    )
    out = capsys.readouterr().out
    token = token_from(out)
    assert "ONLY now" in out and auth.authenticate(token).host == "PC-LAB"

    assert admin.main(["list-agents"]) == 0
    listing = capsys.readouterr().out
    assert (
        "lab-pc" in listing
        and "active" in listing
        and "ingest,read" in listing
        and token not in listing
    )

    agent_id = auth.authenticate(token).agent_id
    assert admin.main(["revoke-agent", "--id", agent_id]) == 0
    assert auth.authenticate(token) is None
    assert admin.main(["list-agents"]) == 0 and "REVOKED" in capsys.readouterr().out
    assert admin.main(["revoke-agent", "--id", "agt_missing"]) == 1


@pytest.mark.parametrize(
    "args",
    [
        ["--name", "bad name!", "--host", "PC"],
        ["--name", "x", "--host", ""],
        ["--name", "x", "--host", "PC", "--scopes", "admin"],
        ["--name", "x", "--host", "PC", "--scopes", ""],
    ],
)
def test_invalid_agents_are_refused(env, capsys, args):
    assert admin.main(["create-agent"] + args) == 2
    assert "Error:" in capsys.readouterr().out and db.list_agents() == []


def test_the_audit_log_records_admin_actions_but_never_tokens(env, capsys):
    admin.main(["create-agent", "--name", "lab-pc", "--host", "PC-LAB"])
    token = token_from(capsys.readouterr().out)
    admin.main(["revoke-agent", "--id", auth.authenticate(token).agent_id])
    path = env / "server_audit.jsonl"
    events = [json.loads(line)["event"] for line in path.read_text().splitlines()]
    assert (
        events == ["agent_created", "agent_revoked"]
        and token not in path.read_text()
        and AuditLog(path).verify()
    )


def test_two_agents_get_different_tokens_and_cannot_use_each_others(env):
    a_id, a_token = auth.register_agent("a", "PC-A", ("ingest",))
    b_id, b_token = auth.register_agent("b", "PC-B", ("ingest",))
    assert (
        a_token != b_token
        and auth.authenticate(a_token).host == "PC-A"
        and auth.authenticate(b_token).host == "PC-B"
    )
    assert (
        auth.authenticate("fx_" + "A" * 43) is None
        and auth.authenticate("") is None
        and auth.authenticate("Bearer " + a_token) is None
    )


def test_last_seen_is_updated_when_an_agent_calls(env):
    client = TestClient(create_app(ServerConfig(audit_path=env / "a.jsonl")))
    _, token = auth.register_agent("a", "PC-A", ("read",))
    assert db.list_agents()[0]["last_seen"] is None
    assert client.get("/v1/alerts", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert db.list_agents()[0]["last_seen"] is not None


def test_the_server_refuses_plain_http_on_other_addresses(env, capsys, monkeypatch):
    monkeypatch.setattr(server_run, "load_env", list)
    started = []
    monkeypatch.setattr(server_run.uvicorn, "run", lambda *a, **k: started.append(k))
    assert server_run.main(["--host", "0.0.0.0"]) == 2 and not started
    assert "Refusing to serve plain HTTP" in capsys.readouterr().out
    assert (
        server_run.main(["--host", "127.0.0.1", "--port", "9999"]) == 0
        and started[0]["port"] == 9999
    )
    assert (
        server_run.main(["--host", "0.0.0.0", "--ssl-certfile", "c.pem", "--ssl-keyfile", "k.pem"])
        == 0
    )
    assert server_run.main(["--host", "0.0.0.0", "--allow-plain-http"]) == 0
