"""Tiny SQLite store: raw events and alerts."""

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def db_path() -> Path:
    return Path(os.getenv("FLUXO_DB", PROJECT_ROOT / "data" / "fluxo.db"))


def connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alerts (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts REAL NOT NULL,
               severity TEXT NOT NULL,
               rule TEXT NOT NULL,
               host TEXT NOT NULL,
               summary TEXT NOT NULL
           )"""
    )
    # Older databases (part 2) have no mitre column: add it once.
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)")}
    if "mitre" not in columns:
        conn.execute("ALTER TABLE alerts ADD COLUMN mitre TEXT")
    if "enrichment" not in columns:
        conn.execute("ALTER TABLE alerts ADD COLUMN enrichment TEXT")
    if "tactic" not in columns:
        conn.execute("ALTER TABLE alerts ADD COLUMN tactic TEXT")
    if "entities" not in columns:
        conn.execute("ALTER TABLE alerts ADD COLUMN entities TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS incident_reports (
               incident_id INTEGER PRIMARY KEY,
               ts REAL NOT NULL,
               backend TEXT NOT NULL,
               model TEXT NOT NULL,
               mode TEXT NOT NULL,
               source TEXT NOT NULL,
               report TEXT NOT NULL
           )"""
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS incident_state (incident_id INTEGER PRIMARY KEY, status TEXT NOT NULL, updated REAL NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS enrich_cache (key TEXT PRIMARY KEY, ts REAL NOT NULL, value TEXT NOT NULL)"
    )
    conn.execute("CREATE TABLE IF NOT EXISTS enrich_calls (service TEXT NOT NULL, ts REAL NOT NULL)")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS events (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts REAL NOT NULL,
               type TEXT NOT NULL,
               host TEXT NOT NULL,
               data TEXT NOT NULL
           )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)")
    event_cols = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
    if "event_id" not in event_cols:
        conn.execute("ALTER TABLE events ADD COLUMN event_id TEXT")
    if "agent_id" not in event_cols:
        conn.execute("ALTER TABLE events ADD COLUMN agent_id TEXT")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id ON events (event_id) WHERE event_id IS NOT NULL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS agents (
               agent_id TEXT PRIMARY KEY,
               name TEXT NOT NULL,
               host TEXT NOT NULL,
               scopes TEXT NOT NULL,
               token_hash TEXT NOT NULL UNIQUE,
               created REAL NOT NULL,
               last_seen REAL,
               revoked INTEGER NOT NULL DEFAULT 0
           )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS response_actions (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ts REAL NOT NULL,
               action TEXT NOT NULL,
               target TEXT NOT NULL,
               detail TEXT NOT NULL,
               status TEXT NOT NULL DEFAULT 'active'
           )"""
    )
    return conn


def add_alert(
    severity: str,
    rule: str,
    host: str,
    summary: str,
    ts: float | None = None,
    mitre: str | None = None,
    enrichment: list | None = None,
    tactic: str | None = None,
    entities: list | None = None,
) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT INTO alerts (ts, severity, rule, host, summary, mitre, enrichment, tactic, entities) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ts if ts is not None else time.time(),
                severity,
                rule,
                host,
                summary,
                mitre,
                json.dumps(enrichment) if enrichment else None,
                tactic,
                json.dumps(entities) if entities else None,
            ),
        )


def get_alerts(limit: int = 50) -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, ts, severity, rule, host, summary, mitre, enrichment, tactic, entities FROM alerts ORDER BY ts DESC LIMIT ?",
            (limit,),
        ).fetchall()


def add_events(events: list[dict]) -> None:
    rows = [(e["ts"], e["type"], e["host"], json.dumps(e["data"], default=str)) for e in events]
    if not rows:
        return
    with closing(connect()) as conn, conn:
        conn.executemany("INSERT INTO events (ts, type, host, data) VALUES (?, ?, ?, ?)", rows)


def prune_events(days: int = 7) -> None:
    cutoff = time.time() - days * 86400
    with closing(connect()) as conn, conn:
        conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))


# ---------------------------------------------------------------- response journal
def add_action(action: str, target: str, detail: dict | None = None) -> int:
    with closing(connect()) as conn, conn:
        cur = conn.execute(
            "INSERT INTO response_actions (ts, action, target, detail) VALUES (?, ?, ?, ?)",
            (time.time(), action, target, json.dumps(detail or {}, default=str)),
        )
        return int(cur.lastrowid)


def get_actions(limit: int = 20) -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, ts, action, target, detail, status FROM response_actions ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def get_action(action_id: int):
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, ts, action, target, detail, status FROM response_actions WHERE id = ?",
            (action_id,),
        ).fetchone()


def set_action_status(action_id: int, status: str) -> None:
    with closing(connect()) as conn, conn:
        conn.execute("UPDATE response_actions SET status = ? WHERE id = ?", (status, action_id))


def mark_undone(action: str, target: str) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "UPDATE response_actions SET status = 'undone' WHERE action = ? AND target = ? AND status = 'active'",
            (action, target),
        )


def alerts_since(ts: float) -> list[sqlite3.Row]:
    """Alerts newer than `ts`, oldest first (input for incident building)."""
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, ts, severity, rule, host, summary, mitre, enrichment, tactic, entities "
            "FROM alerts WHERE ts >= ? ORDER BY ts ASC, id ASC",
            (ts,),
        ).fetchall()


# ---------------------------------------------------------------- incident state
def get_incident_states() -> dict[int, str]:
    with closing(connect()) as conn:
        return {r["incident_id"]: r["status"] for r in conn.execute("SELECT incident_id, status FROM incident_state")}


def set_incident_state(incident_id: int, status: str) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO incident_state (incident_id, status, updated) VALUES (?, ?, ?)",
            (incident_id, status, time.time()),
        )


# ------------------------------------------------------------------ AI reports
def save_report(incident_id: int, result: dict, backend: str = "", model: str = "") -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO incident_reports (incident_id, ts, backend, model, mode, source, report) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (incident_id, time.time(), backend, model, result.get("mode", ""), result.get("source", ""), json.dumps(result, default=str)),
        )


def get_report(incident_id: int) -> dict | None:
    with closing(connect()) as conn:
        row = conn.execute("SELECT report FROM incident_reports WHERE incident_id = ?", (incident_id,)).fetchone()
    return json.loads(row["report"]) if row else None


# ------------------------------------------------------------- server: events and agents
def add_events_deduped(events: list[dict], agent_id: str | None = None) -> list[dict]:
    """Insert events that carry an `event_id`; return only the ones that were NEW (duplicates are ignored)."""
    fresh = []
    with closing(connect()) as conn, conn:
        for e in events:
            cur = conn.execute(
                "INSERT OR IGNORE INTO events (ts, type, host, data, event_id, agent_id) VALUES (?, ?, ?, ?, ?, ?)",
                (e["ts"], e["type"], e["host"], json.dumps(e["data"], default=str), e.get("event_id"), agent_id),
            )
            if cur.rowcount:
                fresh.append(e)
    return fresh


def create_agent(agent_id: str, name: str, host: str, scopes: str, token_hash: str) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT INTO agents (agent_id, name, host, scopes, token_hash, created) VALUES (?, ?, ?, ?, ?, ?)",
            (agent_id, name, host, scopes, token_hash, time.time()),
        )


def find_agent_by_token_hash(token_hash: str):
    with closing(connect()) as conn:
        return conn.execute("SELECT * FROM agents WHERE token_hash = ?", (token_hash,)).fetchone()


def touch_agent(agent_id: str) -> None:
    with closing(connect()) as conn, conn:
        conn.execute("UPDATE agents SET last_seen = ? WHERE agent_id = ?", (time.time(), agent_id))


def list_agents() -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT agent_id, name, host, scopes, created, last_seen, revoked FROM agents ORDER BY created"
        ).fetchall()


def revoke_agent(agent_id: str) -> bool:
    with closing(connect()) as conn, conn:
        return conn.execute("UPDATE agents SET revoked = 1 WHERE agent_id = ?", (agent_id,)).rowcount > 0
