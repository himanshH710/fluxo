"""Shared cache and call log for the free reputation APIs.

Both the agent and the chat assistant use these tables, so the rate limits
(per minute and per day) are respected across processes, not per process.
"""

import json
import time

from core.store import db


def get(key: str, ttl_seconds: float):
    row = db.cache_get(key)
    if row and time.time() - row["ts"] <= ttl_seconds:
        return json.loads(row["value"])
    return None


def put(key: str, value) -> None:
    db.cache_put(key, value)


def record_call(service: str) -> None:
    db.call_record(service)


def calls_since(service: str, seconds: float) -> int:
    return db.calls_count_since(service, time.time() - seconds)


def seconds_since_utc_midnight() -> int:
    t = time.gmtime()
    return t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec


def calls_today(service: str) -> int:
    return calls_since(service, seconds_since_utc_midnight())
