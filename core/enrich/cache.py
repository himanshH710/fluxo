"""Shared cache and call log for the free reputation APIs.

Both the agent and the chat assistant use these tables, so the rate limits
(per minute and per day) are respected across processes, not per process.
"""

import json
import time
from contextlib import closing

from core.store.db import connect


def get(key: str, ttl_seconds: float):
    with closing(connect()) as conn:
        row = conn.execute("SELECT ts, value FROM enrich_cache WHERE key = ?", (key,)).fetchone()
    if row and time.time() - row["ts"] <= ttl_seconds:
        return json.loads(row["value"])
    return None


def put(key: str, value) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO enrich_cache (key, ts, value) VALUES (?, ?, ?)",
            (key, time.time(), json.dumps(value)),
        )


def record_call(service: str) -> None:
    now = time.time()
    with closing(connect()) as conn, conn:
        conn.execute("INSERT INTO enrich_calls (service, ts) VALUES (?, ?)", (service, now))
        conn.execute("DELETE FROM enrich_calls WHERE ts < ?", (now - 2 * 86400,))


def calls_since(service: str, seconds: float) -> int:
    with closing(connect()) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM enrich_calls WHERE service = ? AND ts >= ?",
            (service, time.time() - seconds),
        ).fetchone()
    return int(row["n"])


def seconds_since_utc_midnight() -> int:
    t = time.gmtime()
    return t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec


def calls_today(service: str) -> int:
    return calls_since(service, seconds_since_utc_midnight())
