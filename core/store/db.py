"""Storage for events, alerts, incidents, agents and caches.

One module, two databases: SQLite (the default, a single local file) and PostgreSQL
(set FLUXO_DB_URL). The rest of Fluxo only calls the functions below, so it does not know
or care which database is behind them. Rows come back as mappings: row["column"].

    FLUXO_DB_URL=postgresql+psycopg://user:password@host:5432/fluxo     use PostgreSQL
    FLUXO_DB=path\\to\\file.db                                            use a specific SQLite file
    (neither)                                                            data/fluxo.db in the project
"""

import json
import os
import threading
import time
from pathlib import Path

from sqlalchemy import create_engine, delete, func, inspect, select, text, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.engine import URL, Engine
from sqlalchemy.pool import NullPool

from core.store import schema as t

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_engines: dict[str, Engine] = {}
_lock = threading.Lock()


# ------------------------------------------------------------------- connection
def db_path() -> Path:
    return Path(os.getenv("FLUXO_DB", PROJECT_ROOT / "data" / "fluxo.db"))


def database_url() -> URL:
    configured = os.getenv("FLUXO_DB_URL", "").strip()
    if configured:
        return (
            URL.create("sqlite", database=configured[len("sqlite:///") :])
            if configured.startswith("sqlite:///")
            else _parse(configured)
        )
    return URL.create("sqlite", database=str(db_path()))


def _parse(url: str) -> URL:
    from sqlalchemy.engine import make_url

    return make_url(url)


def _upgrade_legacy_sqlite(engine: Engine) -> None:
    """Databases made by earlier versions may lack newer (nullable) columns: add them in place."""
    inspector = inspect(engine)
    with engine.begin() as conn:
        for table in t.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue
            have = {c["name"] for c in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name not in have and column.nullable:
                    ddl = column.type.compile(dialect=engine.dialect)
                    conn.execute(
                        text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {ddl}')
                    )
            for index in (
                table.indexes
            ):  # for example the unique event id index that de-duplication relies on
                index.create(conn, checkfirst=True)


def ensure_schema(engine: Engine) -> None:
    mode = os.getenv(
        "FLUXO_SCHEMA_MODE", "migrate" if engine.dialect.name == "postgresql" else "create_all"
    )
    if mode == "migrate":
        from core.store.migrate import upgrade

        upgrade(engine)
        return
    if engine.dialect.name == "sqlite":
        _upgrade_legacy_sqlite(engine)
    t.metadata.create_all(engine)


def get_engine() -> Engine:
    url = database_url()
    key = url.render_as_string(hide_password=False)
    with _lock:
        engine = _engines.get(key)
        if engine is None:
            if url.get_backend_name() == "sqlite":
                if url.database and url.database != ":memory:":
                    Path(url.database).parent.mkdir(parents=True, exist_ok=True)
                engine = create_engine(url, poolclass=NullPool, connect_args={"timeout": 10})
            else:
                engine = create_engine(url, pool_size=5, max_overflow=10, pool_pre_ping=True)
            ensure_schema(engine)
            _engines[key] = engine
        return engine


def dispose_engines() -> None:
    """Close every pooled connection (used by tests and on shutdown)."""
    with _lock:
        for engine in _engines.values():
            engine.dispose()
        _engines.clear()


def backend_name() -> str:
    return get_engine().dialect.name


def _insert(table):
    """An INSERT that supports ON CONFLICT for whichever database is in use."""
    return (postgresql.insert if backend_name() == "postgresql" else sqlite.insert)(table)


# ----------------------------------------------------------------------- alerts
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
    with get_engine().begin() as conn:
        conn.execute(
            t.alerts.insert().values(
                ts=ts if ts is not None else time.time(),
                severity=severity,
                rule=rule,
                host=host,
                summary=summary,
                mitre=mitre,
                enrichment=json.dumps(enrichment) if enrichment else None,
                tactic=tactic,
                entities=json.dumps(entities) if entities else None,
            )
        )


_ALERT_COLUMNS = [
    t.alerts.c.id,
    t.alerts.c.ts,
    t.alerts.c.severity,
    t.alerts.c.rule,
    t.alerts.c.host,
    t.alerts.c.summary,
    t.alerts.c.mitre,
    t.alerts.c.enrichment,
    t.alerts.c.tactic,
    t.alerts.c.entities,
]


def get_alerts(limit: int = 50) -> list:
    with get_engine().connect() as conn:
        return (
            conn.execute(
                select(*_ALERT_COLUMNS)
                .order_by(t.alerts.c.ts.desc(), t.alerts.c.id.desc())
                .limit(limit)
            )
            .mappings()
            .all()
        )


def alerts_since(ts: float) -> list:
    """Alerts newer than `ts`, oldest first (input for incident building)."""
    with get_engine().connect() as conn:
        return (
            conn.execute(
                select(*_ALERT_COLUMNS)
                .where(t.alerts.c.ts >= ts)
                .order_by(t.alerts.c.ts, t.alerts.c.id)
            )
            .mappings()
            .all()
        )


def alerts_per_hour(hours: int = 24) -> dict:
    """Average number of alerts per hour over the last `hours` hours.

    Returns {"alerts": total_count, "hours": hours, "per_hour": average}.
    Used to measure the real-world false-positive rate on a day of normal use.
    """
    now = time.time()
    rows = alerts_since(now - hours * 3600)
    return {"alerts": len(rows), "hours": hours, "per_hour": len(rows) / hours}


# ----------------------------------------------------------------------- events
def add_events(events: list[dict]) -> None:
    rows = [
        {
            "ts": e["ts"],
            "type": e["type"],
            "host": e["host"],
            "data": json.dumps(e["data"], default=str),
        }
        for e in events
    ]
    if rows:
        with get_engine().begin() as conn:
            conn.execute(t.events.insert(), rows)


def add_events_deduped(events: list[dict], agent_id: str | None = None) -> list[dict]:
    """Insert events carrying an `event_id`; return only the ones that were NEW (duplicates are ignored)."""
    if not events:
        return []
    rows = [
        {
            "ts": e["ts"],
            "type": e["type"],
            "host": e["host"],
            "data": json.dumps(e["data"], default=str),
            "event_id": e.get("event_id"),
            "agent_id": agent_id,
        }
        for e in events
    ]
    with get_engine().begin() as conn:
        stmt = _insert(t.events).on_conflict_do_nothing().returning(t.events.c.event_id)
        inserted = set(conn.execute(stmt, rows).scalars().all())
    seen_in_batch: set = set()
    fresh = []
    for e in events:
        eid = e.get("event_id")
        if eid is None:
            fresh.append(e)
        elif eid in inserted and eid not in seen_in_batch:
            seen_in_batch.add(eid)
            fresh.append(e)
    return fresh


def prune_events(days: int = 7) -> None:
    with get_engine().begin() as conn:
        conn.execute(delete(t.events).where(t.events.c.ts < time.time() - days * 86400))


# ------------------------------------------------------------- response journal
def add_action(action: str, target: str, detail: dict | None = None) -> int:
    with get_engine().begin() as conn:
        result = conn.execute(
            t.response_actions.insert()
            .values(
                ts=time.time(),
                action=action,
                target=target,
                detail=json.dumps(detail or {}, default=str),
            )
            .returning(t.response_actions.c.id)
        )
        return int(result.scalar_one())


def get_actions(limit: int = 20) -> list:
    with get_engine().connect() as conn:
        return (
            conn.execute(
                select(t.response_actions).order_by(t.response_actions.c.id.desc()).limit(limit)
            )
            .mappings()
            .all()
        )


def get_action(action_id: int):
    with get_engine().connect() as conn:
        return (
            conn.execute(select(t.response_actions).where(t.response_actions.c.id == action_id))
            .mappings()
            .first()
        )


def set_action_status(action_id: int, status: str) -> None:
    with get_engine().begin() as conn:
        conn.execute(
            update(t.response_actions)
            .where(t.response_actions.c.id == action_id)
            .values(status=status)
        )


def mark_undone(action: str, target: str) -> None:
    with get_engine().begin() as conn:
        conn.execute(
            update(t.response_actions)
            .where(
                t.response_actions.c.action == action,
                t.response_actions.c.target == target,
                t.response_actions.c.status == "active",
            )
            .values(status="undone")
        )


# --------------------------------------------------------------- incident state
def get_incident_states() -> dict[int, str]:
    with get_engine().connect() as conn:
        return {
            r["incident_id"]: r["status"] for r in conn.execute(select(t.incident_state)).mappings()
        }


def set_incident_state(incident_id: int, status: str) -> None:
    values = {"incident_id": incident_id, "status": status, "updated": time.time()}
    with get_engine().begin() as conn:
        stmt = _insert(t.incident_state)
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=["incident_id"],
                set_={"status": status, "updated": values["updated"]},
            ),
            values,
        )


# --------------------------------------------------------------------- AI reports
def save_report(incident_id: int, result: dict, backend: str = "", model: str = "") -> None:
    values = {
        "incident_id": incident_id,
        "ts": time.time(),
        "backend": backend,
        "model": model,
        "mode": result.get("mode", ""),
        "source": result.get("source", ""),
        "report": json.dumps(result, default=str),
    }
    with get_engine().begin() as conn:
        stmt = _insert(t.incident_reports)
        update_cols = {k: v for k, v in values.items() if k != "incident_id"}
        conn.execute(
            stmt.on_conflict_do_update(index_elements=["incident_id"], set_=update_cols), values
        )


def get_report(incident_id: int) -> dict | None:
    with get_engine().connect() as conn:
        row = conn.execute(
            select(t.incident_reports.c.report).where(
                t.incident_reports.c.incident_id == incident_id
            )
        ).first()
    return json.loads(row[0]) if row else None


# ------------------------------------------------------------------ agents (server)
def create_agent(agent_id: str, name: str, host: str, scopes: str, token_hash: str) -> None:
    with get_engine().begin() as conn:
        conn.execute(
            t.agents.insert().values(
                agent_id=agent_id,
                name=name,
                host=host,
                scopes=scopes,
                token_hash=token_hash,
                created=time.time(),
            )
        )


def find_agent_by_token_hash(token_hash: str):
    with get_engine().connect() as conn:
        return (
            conn.execute(select(t.agents).where(t.agents.c.token_hash == token_hash))
            .mappings()
            .first()
        )


def touch_agent(agent_id: str) -> None:
    with get_engine().begin() as conn:
        conn.execute(
            update(t.agents).where(t.agents.c.agent_id == agent_id).values(last_seen=time.time())
        )


def list_agents() -> list:
    with get_engine().connect() as conn:
        return (
            conn.execute(
                select(
                    t.agents.c.agent_id,
                    t.agents.c.name,
                    t.agents.c.host,
                    t.agents.c.scopes,
                    t.agents.c.created,
                    t.agents.c.last_seen,
                    t.agents.c.revoked,
                ).order_by(t.agents.c.created)
            )
            .mappings()
            .all()
        )


def revoke_agent(agent_id: str) -> bool:
    with get_engine().begin() as conn:
        return (
            conn.execute(
                update(t.agents).where(t.agents.c.agent_id == agent_id).values(revoked=1)
            ).rowcount
            > 0
        )


# -------------------------------------------------------- enrichment cache and call log
def cache_get(key: str):
    with get_engine().connect() as conn:
        return (
            conn.execute(
                select(t.enrich_cache.c.ts, t.enrich_cache.c.value).where(
                    t.enrich_cache.c.key == key
                )
            )
            .mappings()
            .first()
        )


def cache_put(key: str, value) -> None:
    values = {"key": key, "ts": time.time(), "value": json.dumps(value)}
    with get_engine().begin() as conn:
        stmt = _insert(t.enrich_cache)
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=["key"], set_={"ts": values["ts"], "value": values["value"]}
            ),
            values,
        )


def call_record(service: str) -> None:
    now = time.time()
    with get_engine().begin() as conn:
        conn.execute(t.enrich_calls.insert().values(service=service, ts=now))
        conn.execute(delete(t.enrich_calls).where(t.enrich_calls.c.ts < now - 2 * 86400))


def calls_count_since(service: str, since: float) -> int:
    with get_engine().connect() as conn:
        return int(
            conn.execute(
                select(func.count())
                .select_from(t.enrich_calls)
                .where(t.enrich_calls.c.service == service, t.enrich_calls.c.ts >= since)
            ).scalar_one()
        )
