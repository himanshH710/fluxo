import json
import time

import pytest
from fastapi.testclient import TestClient

from core.detection.engine import DetectionEngine, load_rules
from core.schema import to_normalized
from core.store import db
from core.store.db import get_alerts
from policy.audit import AuditLog
from server import auth
from server.app import ServerConfig, create_app
from tests.attack_sim.scenarios import SCENARIOS
from tests.conftest import wipe_database

HOST_NAME = "PC-LAB"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "server.db"))
    return tmp_path


def build(env, **overrides):
    overrides.setdefault("audit_path", env / "audit.jsonl")
    config = ServerConfig(**overrides)
    app = create_app(config)
    return TestClient(app, raise_server_exceptions=False), config


def agent(scopes=("ingest", "read"), host=HOST_NAME, name="lab"):
    agent_id, token = auth.register_agent(name, host, scopes)
    return agent_id, {"Authorization": f"Bearer {token}"}, token


def modified(n, start=None, host=HOST_NAME):
    start = start or time.time() - 60
    return [
        to_normalized(
            {
                "ts": start + i * 0.1,
                "type": "file_modified",
                "host": host,
                "data": {"root": "/w", "path": f"f{i}.txt", "sha256": None},
            }
        )
        for i in range(n)
    ]


# ---------------------------------------------------------------- basics
def test_health_is_open_and_api_docs_are_not_exposed(env):
    client, _ = build(env)
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/docs").status_code == 404 and client.get("/openapi.json").status_code == 404


def test_ingest_creates_alerts_that_the_read_endpoints_return(env):
    client, _ = build(env)
    _, headers, _ = agent()
    result = client.post("/v1/events", json={"events": modified(25)}, headers=headers).json()
    assert (
        result["accepted"] == 25 and result["alerts_created"] == 1 and result["rejected_count"] == 0
    )
    alerts = client.get("/v1/alerts", headers=headers).json()["alerts"]
    assert alerts[0]["rule"] == "MASS_FILE_CHANGE" and alerts[0]["tactic"] == "impact"
    incidents = client.get("/v1/incidents?min_priority=P1", headers=headers).json()["incidents"]
    assert incidents[0]["priority"] == "P1"
    detail = client.get(
        f"/v1/incidents/{incidents[0]['id'].removeprefix('INC-')}", headers=headers
    ).json()
    assert detail["timeline"][0]["rule"] == "MASS_FILE_CHANGE"
    assert client.get("/v1/incidents/9999", headers=headers).status_code == 404


@pytest.mark.parametrize(
    "url",
    [
        "/v1/alerts?limit=0",
        "/v1/alerts?limit=500",
        "/v1/alerts?min_severity=urgent",
        "/v1/incidents?min_priority=P9",
        "/v1/incidents?status=deleted",
        "/v1/incidents/abc",
    ],
)
def test_query_parameters_are_validated(env, url):
    client, _ = build(env)
    _, headers, _ = agent()
    assert client.get(url, headers=headers).status_code == 422


# ------------------------------------------------------------------ auth
def test_missing_malformed_unknown_and_revoked_tokens_are_refused(env):
    client, _ = build(env)
    agent_id, headers, token = agent()
    body = {"events": modified(1)}
    for header in (
        {},
        {"Authorization": "Basic abc"},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer fx_wrong"},
        {"Authorization": "Bearer " + "x" * 500},
    ):
        r = client.post("/v1/events", json=body, headers=header)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert client.post("/v1/events", json=body, headers=headers).status_code == 200
    db.revoke_agent(agent_id)
    assert client.post("/v1/events", json=body, headers=headers).status_code == 401


def test_scopes_are_enforced_in_both_directions(env):
    client, _ = build(env)
    _, ingest_only, _ = agent(("ingest",), name="a")
    _, read_only, _ = agent(("read",), name="b")
    assert client.get("/v1/alerts", headers=ingest_only).status_code == 403
    assert client.post("/v1/events", json={"events": []}, headers=read_only).status_code == 403
    assert client.post("/v1/events", json={"events": []}, headers=ingest_only).status_code == 200
    assert client.get("/v1/alerts", headers=read_only).status_code == 200


def test_repeated_failed_logins_from_one_client_are_throttled_and_logged_without_the_token(env):
    client, config = build(env, failed_auth_per_minute=3)
    codes = [
        client.get("/v1/alerts", headers={"Authorization": "Bearer fx_secretguess"}).status_code
        for _ in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]
    log = (env / "audit.jsonl").read_text()
    assert "auth_failed" in log and "fx_secretguess" not in log
    assert AuditLog(env / "audit.jsonl").verify()


def test_tokens_are_stored_only_as_hashes(env):
    build(env)
    _, _, token = agent()
    assert token.startswith("fx_") and len(token) > 40
    row = db.find_agent_by_token_hash(auth.hash_token(token))
    assert row["token_hash"] != token
    if (
        db.backend_name() == "sqlite"
    ):  # also look at the raw file: the token itself must not be anywhere in it
        assert token not in (env / "server.db").read_bytes().decode("latin-1")


def test_api_rate_limit_applies_per_agent_with_a_retry_hint(env):
    now = [0.0]
    client, _ = build(env, requests_per_minute=3, clock=lambda: now[0])
    _, one, _ = agent(name="one")
    _, two, _ = agent(name="two", host="OTHER-PC")
    assert [client.get("/v1/alerts", headers=one).status_code for _ in range(3)] == [200, 200, 200]
    limited = client.get("/v1/alerts", headers=one)
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) > 0
    assert (
        client.get("/v1/alerts", headers=two).status_code == 200
    )  # a different agent is unaffected
    now[0] = 61.0
    assert client.get("/v1/alerts", headers=one).status_code == 200


# --------------------------------------------------------- validation of batches
def test_duplicates_are_ignored_and_do_not_raise_alerts_twice(env):
    client, _ = build(env)
    _, headers, _ = agent()
    events = modified(25)
    first = client.post("/v1/events", json={"events": events}, headers=headers).json()
    again = client.post("/v1/events", json={"events": events}, headers=headers).json()
    assert (first["accepted"], first["alerts_created"]) == (25, 1)
    assert (again["accepted"], again["duplicates"], again["alerts_created"]) == (0, 25, 0)
    assert len(get_alerts()) == 1


def test_bad_events_are_rejected_individually_with_a_reason_and_good_ones_still_count(env):
    client, _ = build(env)
    _, headers, _ = agent()
    good = modified(2)
    bogus = to_normalized(
        {
            "ts": time.time(),
            "type": "usb_device_new",
            "host": HOST_NAME,
            "data": {"mountpoint": "E:\\", "fstype": "x"},
        }
    )
    bogus["event"]["action"] = "teleport"
    batch = [
        good[0],
        {"event_id": "nope"},
        bogus,
        "not even an object",
        good[1],
        to_normalized(
            {
                "ts": time.time(),
                "type": "usb_device_new",
                "host": "OTHER-PC",
                "data": {"mountpoint": "E:\\", "fstype": "x"},
            }
        ),
    ]
    result = client.post("/v1/events", json={"events": batch}, headers=headers).json()
    assert result["accepted"] == 2 and result["rejected_count"] == 4
    reasons = {r["index"]: r["reason"] for r in result["rejected"]}
    assert set(reasons) == {1, 2, 3, 5}
    assert "unknown event action" in reasons[2] and "does not match the host" in reasons[5]
    assert "nope" not in json.dumps(result)  # submitted values are never echoed back


def test_timestamps_outside_the_accepted_window_are_rejected(env):
    now = 1_800_000_000.0
    client, _ = build(env, now=lambda: now)
    _, headers, _ = agent()
    make = lambda offset: to_normalized(
        {
            "ts": now + offset,
            "type": "usb_device_new",
            "host": HOST_NAME,
            "data": {"mountpoint": "E:\\", "fstype": "x"},
        }
    )
    result = client.post(
        "/v1/events",
        json={"events": [make(0), make(200), make(400), make(-3 * 86400), make(-8 * 86400)]},
        headers=headers,
    ).json()
    assert result["accepted"] == 3
    assert [r["index"] for r in result["rejected"]] == [2, 4]
    assert (
        "future" in result["rejected"][0]["reason"]
        and "retention" in result["rejected"][1]["reason"]
    )


@pytest.mark.parametrize(
    "body,code",
    [
        (b"not json", 400),
        (b"[1, 2]", 422),
        (b'{"events": "x"}', 422),
        (b'{"events": [], "extra": 1}', 422),
        (b"{}", 422),
    ],
)
def test_malformed_bodies_get_clear_errors(env, body, code):
    client, _ = build(env)
    _, headers, _ = agent()
    assert (
        client.post(
            "/v1/events", content=body, headers={**headers, "Content-Type": "application/json"}
        ).status_code
        == code
    )


def test_size_limits(env):
    client, _ = build(env, max_events=5)
    _, headers, _ = agent()
    assert (
        client.post("/v1/events", json={"events": modified(6)}, headers=headers).status_code == 422
    )
    assert (
        client.post("/v1/events", json={"events": modified(5)}, headers=headers).status_code == 200
    )
    small, _ = build(env, max_body_bytes=1000, audit_path=env / "small.jsonl")
    assert (
        small.post("/v1/events", json={"events": modified(5)}, headers=headers).status_code == 413
    )


def test_an_unexpected_failure_returns_a_generic_error_and_is_logged(env, monkeypatch):
    client, _ = build(env)
    _, headers, _ = agent()
    monkeypatch.setattr(
        "server.app.ingest",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret internal detail")),
    )
    response = client.post("/v1/events", json={"events": modified(1)}, headers=headers)
    assert response.status_code == 500 and response.json() == {"detail": "internal error"}
    assert (
        "server_error" in (env / "audit.jsonl").read_text()
        and "secret internal detail" not in response.text
    )


def test_ingest_is_recorded_in_the_audit_log_with_counts_only(env):
    client, _ = build(env)
    agent_id, headers, token = agent()
    client.post("/v1/events", json={"events": modified(25)}, headers=headers)
    records = [json.loads(line) for line in (env / "audit.jsonl").read_text().splitlines()]
    ingest = next(r for r in records if r["event"] == "ingest")
    assert (ingest["agent"], ingest["received"], ingest["accepted"], ingest["alerts"]) == (
        agent_id,
        25,
        25,
        1,
    )
    assert token not in (env / "audit.jsonl").read_text() and AuditLog(env / "audit.jsonl").verify()


# ----------------------------------------------------------- the key guarantee
def test_the_server_raises_exactly_the_same_alerts_as_the_local_pipeline_for_every_scenario(
    env, monkeypatch
):
    """Wire format, validation, dedupe and storage must not change what the rules see."""
    rules = load_rules()
    for index, scenario in enumerate(SCENARIOS):
        if not scenario.events:
            continue
        wipe_database()  # every scenario starts from an empty store
        horizon = max(e["ts"] for e in scenario.events) + 10
        client, _ = build(env, now=lambda h=horizon: h, audit_path=env / f"a{index}.jsonl")
        _, headers, _ = agent()
        events = [to_normalized(e) for e in scenario.events]
        for start in range(0, len(events), 400):
            response = client.post(
                "/v1/events", json={"events": events[start : start + 400]}, headers=headers
            )
            assert response.status_code == 200 and response.json()["rejected_count"] == 0, (
                scenario.id
            )
        local = sorted({a["rule"] for a in DetectionEngine(rules).process(scenario.events)})
        served = sorted({row["rule"] for row in get_alerts(limit=200)})
        assert served == local, f"{scenario.id}: local {local} but server {served}"
