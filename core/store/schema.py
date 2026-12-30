"""The database schema, defined once for both SQLite and PostgreSQL."""

from sqlalchemy import (
    BigInteger,
    Column,
    Float,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    text,
)

metadata = MetaData()

# BIGSERIAL on PostgreSQL; a plain INTEGER primary key on SQLite (which it needs for auto-increment).
BigId = BigInteger().with_variant(Integer, "sqlite")
Timestamp = Float(53)  # double precision: timestamps keep microsecond accuracy

alerts = Table(
    "alerts",
    metadata,
    Column("id", BigId, primary_key=True, autoincrement=True),
    Column("ts", Timestamp, nullable=False),
    Column("severity", Text, nullable=False),
    Column("rule", Text, nullable=False),
    Column("host", Text, nullable=False),
    Column("summary", Text, nullable=False),
    Column("mitre", Text),
    Column("enrichment", Text),
    Column("tactic", Text),
    Column("entities", Text),
)
Index("idx_alerts_ts", alerts.c.ts)

events = Table(
    "events",
    metadata,
    Column("id", BigId, primary_key=True, autoincrement=True),
    Column("ts", Timestamp, nullable=False),
    Column("type", Text, nullable=False),
    Column("host", Text, nullable=False),
    Column("data", Text, nullable=False),
    Column("event_id", Text),
    Column("agent_id", Text),
)
Index("idx_events_ts", events.c.ts)
Index(
    "idx_events_event_id",
    events.c.event_id,
    unique=True,
    sqlite_where=text("event_id IS NOT NULL"),
    postgresql_where=text("event_id IS NOT NULL"),
)

response_actions = Table(
    "response_actions",
    metadata,
    Column("id", BigId, primary_key=True, autoincrement=True),
    Column("ts", Timestamp, nullable=False),
    Column("action", Text, nullable=False),
    Column("target", Text, nullable=False),
    Column("detail", Text, nullable=False),
    Column("status", Text, nullable=False, server_default="active"),
)

incident_state = Table(
    "incident_state",
    metadata,
    Column("incident_id", BigInteger, primary_key=True, autoincrement=False),
    Column("status", Text, nullable=False),
    Column("updated", Timestamp, nullable=False),
)

incident_reports = Table(
    "incident_reports",
    metadata,
    Column("incident_id", BigInteger, primary_key=True, autoincrement=False),
    Column("ts", Timestamp, nullable=False),
    Column("backend", Text, nullable=False),
    Column("model", Text, nullable=False),
    Column("mode", Text, nullable=False),
    Column("source", Text, nullable=False),
    Column("report", Text, nullable=False),
)

enrich_cache = Table(
    "enrich_cache",
    metadata,
    Column("key", Text, primary_key=True),
    Column("ts", Timestamp, nullable=False),
    Column("value", Text, nullable=False),
)

enrich_calls = Table(
    "enrich_calls",
    metadata,
    Column("service", Text, nullable=False),
    Column("ts", Timestamp, nullable=False),
)
Index("idx_enrich_calls", enrich_calls.c.service, enrich_calls.c.ts)

agents = Table(
    "agents",
    metadata,
    Column("agent_id", Text, primary_key=True),
    Column("name", Text, nullable=False),
    Column("host", Text, nullable=False),
    Column("scopes", Text, nullable=False),
    Column("token_hash", Text, nullable=False, unique=True),
    Column("created", Timestamp, nullable=False),
    Column("last_seen", Timestamp),
    Column("revoked", Integer, nullable=False, server_default="0"),
)
