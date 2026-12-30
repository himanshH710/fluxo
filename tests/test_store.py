import json
import sqlite3
import threading
import time
import uuid

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from core.store import db, migrate
from core.store import schema as t
from tests.conftest import PG_URL, using_postgres, wipe_database


def event(i, event_id=None, ts=None):
    return {
        "ts": ts if ts is not None else 1_700_000_000.0 + i,
        "type": "file_modified",
        "host": "pc",
        "data": {"root": "/w", "path": f"f{i}.txt"},
        "event_id": event_id or str(uuid.uuid4()),
    }


def count(table):
    with db.get_engine().connect() as conn:
        return conn.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()


# ------------------------------------------------------------- basic behaviour
def test_alerts_round_trip_with_json_columns_and_precision():
    ts = 1_700_000_000.123456
    db.add_alert(
        "high",
        "RULE",
        "pc",
        "unicode ✓ Привет",
        ts=ts,
        mitre="T1",
        enrichment=[{"a": 1}],
        tactic="impact",
        entities=[["ip", "1.2.3.4"]],
    )
    db.add_alert("low", "OTHER", "pc", "x" * 100_000, ts=ts + 1)
    newest, oldest = db.get_alerts(limit=5)
    assert (
        newest["rule"] == "OTHER"
        and len(newest["summary"]) == 100_000
        and newest["mitre"] is None
        and newest["enrichment"] is None
    )
    assert oldest["ts"] == ts and oldest["summary"] == "unicode ✓ Привет"
    assert json.loads(oldest["enrichment"]) == [{"a": 1}] and json.loads(oldest["entities"]) == [
        ["ip", "1.2.3.4"]
    ]
    assert [a["rule"] for a in db.alerts_since(ts + 0.5)] == ["OTHER"] and len(
        db.get_alerts(limit=1)
    ) == 1


def test_upserts_replace_instead_of_failing():
    db.set_incident_state(7, "open")
    db.set_incident_state(7, "closed")
    assert db.get_incident_states() == {7: "closed"}
    db.save_report(7, {"mode": "informed", "source": "ai", "x": 1}, backend="local", model="m1")
    db.save_report(7, {"mode": "blind", "source": "template"}, backend="cloud", model="m2")
    assert db.get_report(7) == {"mode": "blind", "source": "template"} and db.get_report(8) is None
    db.cache_put("k", {"v": 1})
    first = db.cache_get("k")["ts"]
    time.sleep(0.01)
    db.cache_put("k", {"v": 2})
    assert (
        json.loads(db.cache_get("k")["value"]) == {"v": 2}
        and db.cache_get("k")["ts"] > first
        and count("enrich_cache") == 1
    )


def test_response_journal_ids_and_undo_only_touch_matching_active_rows():
    a = db.add_action("block_ip", "1.2.3.4", {"reason": "x"})
    b = db.add_action("block_ip", "5.6.7.8")
    c = db.add_action("quarantine_file", "1.2.3.4")
    assert a < b < c
    db.mark_undone("block_ip", "1.2.3.4")
    status = {r["id"]: r["status"] for r in db.get_actions()}
    assert status == {a: "undone", b: "active", c: "active"}
    db.set_action_status(b, "undone")
    assert db.get_action(b)["status"] == "undone" and db.get_action(9999) is None
    assert [r["id"] for r in db.get_actions(limit=2)] == [c, b]


def test_agents_lifecycle_and_unique_token_hash():
    db.create_agent("agt_1", "one", "PC1", "ingest", "hash1")
    assert (
        db.find_agent_by_token_hash("hash1")["agent_id"] == "agt_1"
        and db.find_agent_by_token_hash("nope") is None
    )
    with pytest.raises(IntegrityError):
        db.create_agent("agt_2", "two", "PC2", "ingest", "hash1")
    db.touch_agent("agt_1")
    assert db.list_agents()[0]["last_seen"] is not None and db.list_agents()[0]["revoked"] == 0
    assert (
        db.revoke_agent("agt_1")
        and not db.revoke_agent("agt_missing")
        and db.list_agents()[0]["revoked"] == 1
    )


def test_call_log_counts_by_service_and_window():
    for _ in range(3):
        db.call_record("virustotal")
    db.call_record("abuseipdb")
    assert (
        db.calls_count_since("virustotal", time.time() - 60) == 3
        and db.calls_count_since("abuseipdb", time.time() - 60) == 1
    )
    assert db.calls_count_since("virustotal", time.time() + 60) == 0


def test_alerts_per_hour_counts_recent_alerts():
    now = time.time()
    db.add_alert("low", "RULE", "pc", "s", ts=now - 1800)
    db.add_alert("low", "RULE", "pc", "s", ts=now - 3600)
    db.add_alert("low", "RULE", "pc", "s", ts=now - 90000)  # outside 24h window
    result = db.alerts_per_hour(hours=24)
    assert result["alerts"] == 2 and result["hours"] == 24
    assert abs(result["per_hour"] - 2 / 24) < 0.001


def test_prune_removes_only_old_events():
    db.add_events([event(0, ts=time.time() - 10 * 86400), event(1, ts=time.time() - 60)])
    db.prune_events(days=7)
    assert count("events") == 1


# ------------------------------------------------------------------ de-duplication
def test_duplicates_are_ignored_across_batches_and_inside_one_batch():
    first = [event(i) for i in range(5)]
    assert [e["event_id"] for e in db.add_events_deduped(first, "agt")] == [
        e["event_id"] for e in first
    ]
    again = db.add_events_deduped(first + [event(9)], "agt")
    assert len(again) == 1 and count("events") == 6
    twin = event(20)
    assert (
        len(db.add_events_deduped([twin, dict(twin), event(21)], "agt")) == 2
        and count("events") == 8
    )
    assert db.add_events_deduped([], "agt") == []


def test_the_database_itself_refuses_a_duplicate_event_id():
    e = event(0)
    db.add_events_deduped([e], "agt")
    with pytest.raises(IntegrityError):
        with db.get_engine().begin() as conn:
            conn.execute(
                t.events.insert().values(
                    ts=1.0, type="x", host="h", data="{}", event_id=e["event_id"]
                )
            )
    with db.get_engine().begin() as conn:  # local events without an id may repeat freely
        conn.execute(t.events.insert(), [{"ts": 1.0, "type": "x", "host": "h", "data": "{}"}] * 2)


def test_two_senders_racing_with_the_same_events_insert_each_event_exactly_once():
    shared = [event(i) for i in range(60)]
    results, errors = [], []

    def send():
        try:
            results.append(len(db.add_events_deduped([dict(e) for e in shared], "agt")))
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=send) for _ in range(6)]
    [th.start() for th in threads]
    [th.join() for th in threads]
    assert not errors and sum(results) == 60 and count("events") == 60


def test_many_threads_writing_at_once_lose_nothing():
    def work(n):
        for i in range(20):
            db.add_alert("low", "R", f"host{n}", f"alert {n}-{i}", ts=1_700_000_000.0 + n * 100 + i)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    [th.start() for th in threads]
    [th.join() for th in threads]
    assert count("alerts") == 160


def test_a_large_batch_is_handled_quickly():
    batch = [event(i) for i in range(5000)]
    start = time.perf_counter()
    fresh = db.add_events_deduped(batch, "agt")
    elapsed = time.perf_counter() - start
    assert len(fresh) == 5000 and count("events") == 5000 and elapsed < 15
    assert len(db.add_events_deduped(batch, "agt")) == 0


# ---------------------------------------------------------- choosing the database
def test_the_database_url_is_chosen_from_the_environment(monkeypatch, tmp_path):
    monkeypatch.delenv("FLUXO_DB_URL", raising=False)
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "chosen.db"))
    assert db.database_url().get_backend_name() == "sqlite" and db.database_url().database == str(
        tmp_path / "chosen.db"
    )
    monkeypatch.setenv("FLUXO_DB_URL", "postgresql+psycopg://u:secret@h:5432/d")
    url = db.database_url()
    assert url.get_backend_name() == "postgresql" and url.host == "h"
    assert "secret" not in repr(url) and "secret" not in str(
        url
    )  # the password is never printed by accident


def test_sqlite_files_are_created_with_their_folders(monkeypatch, tmp_path):
    monkeypatch.delenv("FLUXO_DB_URL", raising=False)
    target = tmp_path / "new" / "deep" / "fluxo.db"
    monkeypatch.setenv("FLUXO_DB", str(target))
    db.add_alert("low", "R", "pc", "s")
    assert target.exists() and db.backend_name() == "sqlite"


# ----------------------------------------------- upgrading databases from older versions
def test_an_old_sqlite_database_is_upgraded_in_place_and_keeps_its_data(monkeypatch, tmp_path):
    legacy = tmp_path / "old.db"
    raw = sqlite3.connect(legacy)
    raw.executescript("""
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, severity TEXT NOT NULL,
                             rule TEXT NOT NULL, host TEXT NOT NULL, summary TEXT NOT NULL);
        CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, type TEXT NOT NULL,
                             host TEXT NOT NULL, data TEXT NOT NULL);
        INSERT INTO alerts (ts, severity, rule, host, summary) VALUES (1700000000.5, 'high', 'OLD_RULE', 'pc', 'kept');
        INSERT INTO events (ts, type, host, data) VALUES (1700000000.5, 'process_start', 'pc', '{}');
    """)
    raw.commit()
    raw.close()
    monkeypatch.delenv("FLUXO_DB_URL", raising=False)
    monkeypatch.setenv("FLUXO_DB", str(legacy))
    monkeypatch.setenv("FLUXO_SCHEMA_MODE", "create_all")
    old = db.get_alerts()[0]
    assert (
        old["rule"] == "OLD_RULE"
        and old["summary"] == "kept"
        and old["mitre"] is None
        and old["tactic"] is None
    )
    db.add_alert(
        "low",
        "NEW_RULE",
        "pc",
        "s",
        tactic="impact",
        entities=[["ip", "1.1.1.1"]],
        ts=1_700_000_100.0,
    )
    assert db.get_alerts()[0]["tactic"] == "impact"
    e = event(1)
    assert (
        len(db.add_events_deduped([e, dict(e)], "agt")) == 1
    )  # the unique event index was added too
    columns = {c["name"] for c in inspect(db.get_engine()).get_columns("events")}
    assert {"event_id", "agent_id"} <= columns and count("events") == 2
    assert "agents" in inspect(db.get_engine()).get_table_names()


# ------------------------------------------------------------------- migrations
@pytest.fixture
def blank_engine(tmp_path):
    """A brand-new empty database on the backend under test, separate from the test's own."""
    if using_postgres():
        name = "m_" + uuid.uuid4().hex[:10]
        admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
        with admin.connect() as conn:
            conn.execute(text(f'CREATE SCHEMA "{name}"'))
        engine = create_engine(
            make_url(PG_URL).update_query_dict({"options": f"-csearch_path={name}"})
        )
        yield engine
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
        admin.dispose()
    else:
        engine = create_engine(f"sqlite:///{tmp_path / 'migrated.db'}")
        yield engine
        engine.dispose()


def test_migrations_build_exactly_the_schema_the_code_expects(blank_engine):
    migrate.upgrade(blank_engine)
    tables = set(inspect(blank_engine).get_table_names())
    assert set(t.metadata.tables) <= tables and "alembic_version" in tables
    with blank_engine.connect() as conn:
        differences = compare_metadata(MigrationContext.configure(conn), t.metadata)
    assert differences == [], f"migration and models disagree: {differences}"


def test_migrations_can_be_repeated_and_reversed(blank_engine):
    migrate.upgrade(blank_engine)
    migrate.upgrade(blank_engine)  # nothing to do the second time
    migrate.downgrade(blank_engine)
    assert not set(t.metadata.tables) & set(inspect(blank_engine).get_table_names())
    migrate.upgrade(blank_engine)
    assert set(t.metadata.tables) <= set(inspect(blank_engine).get_table_names())


def test_a_migrated_database_works_with_the_storage_functions(blank_engine, monkeypatch):
    migrate.upgrade(blank_engine)
    monkeypatch.delenv("FLUXO_SCHEMA_MODE", raising=False)
    monkeypatch.setenv("FLUXO_DB_URL", blank_engine.url.render_as_string(hide_password=False))
    db.add_alert("high", "R", "pc", "after migration")
    assert (
        db.get_alerts()[0]["summary"] == "after migration"
        and len(db.add_events_deduped([event(1)], "agt")) == 1
    )


def test_wipe_helper_empties_everything():
    db.add_alert("low", "R", "pc", "s")
    db.create_agent("agt_1", "n", "h", "ingest", "hh")
    wipe_database()
    assert count("alerts") == 0 and count("agents") == 0


def test_tests_never_touch_the_real_database(tmp_path):
    from core.store.db import PROJECT_ROOT

    assert not db.database_url().get_backend_name() == "sqlite" or str(tmp_path) in str(
        db.database_url().database
    )
    assert str(PROJECT_ROOT / "data" / "fluxo.db") != str(db.db_path())


def test_the_benchmark_script_runs_and_reports_sane_numbers():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "bench", db.PROJECT_ROOT / "scripts" / "benchmark_ingest.py"
    )
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    result = bench.run(events=1000, batch=250)
    assert (
        result["accepted"] == 1000
        and result["events_per_second"] > 100
        and result["database"] in ("sqlite", "postgresql")
    )
