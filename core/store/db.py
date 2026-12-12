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
    return conn


def add_alert(
    severity: str,
    rule: str,
    host: str,
    summary: str,
    ts: float | None = None,
    mitre: str | None = None,
) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT INTO alerts (ts, severity, rule, host, summary, mitre) VALUES (?, ?, ?, ?, ?, ?)",
            (ts if ts is not None else time.time(), severity, rule, host, summary, mitre),
        )


def get_alerts(limit: int = 50) -> list[sqlite3.Row]:
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT ts, severity, rule, host, summary, mitre FROM alerts ORDER BY ts DESC LIMIT ?",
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
