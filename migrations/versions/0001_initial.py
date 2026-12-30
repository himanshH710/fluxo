"""initial schema: alerts, events, response journal, incident state and reports, caches, agents

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

BIG_ID = sa.BigInteger().with_variant(sa.Integer(), "sqlite")
TS = sa.Float(53)


def upgrade() -> None:
    op.create_table(
        "alerts",
        sa.Column("id", BIG_ID, primary_key=True, autoincrement=True),
        sa.Column("ts", TS, nullable=False),
        sa.Column("severity", sa.Text(), nullable=False),
        sa.Column("rule", sa.Text(), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("mitre", sa.Text()),
        sa.Column("enrichment", sa.Text()),
        sa.Column("tactic", sa.Text()),
        sa.Column("entities", sa.Text()),
    )
    op.create_index("idx_alerts_ts", "alerts", ["ts"])
    op.create_table(
        "events",
        sa.Column("id", BIG_ID, primary_key=True, autoincrement=True),
        sa.Column("ts", TS, nullable=False),
        sa.Column("type", sa.Text(), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("data", sa.Text(), nullable=False),
        sa.Column("event_id", sa.Text()),
        sa.Column("agent_id", sa.Text()),
    )
    op.create_index("idx_events_ts", "events", ["ts"])
    op.create_index(
        "idx_events_event_id",
        "events",
        ["event_id"],
        unique=True,
        sqlite_where=sa.text("event_id IS NOT NULL"),
        postgresql_where=sa.text("event_id IS NOT NULL"),
    )
    op.create_table(
        "response_actions",
        sa.Column("id", BIG_ID, primary_key=True, autoincrement=True),
        sa.Column("ts", TS, nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("target", sa.Text(), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False, server_default="active"),
    )
    op.create_table(
        "incident_state",
        sa.Column("incident_id", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("updated", TS, nullable=False),
    )
    op.create_table(
        "incident_reports",
        sa.Column("incident_id", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("ts", TS, nullable=False),
        sa.Column("backend", sa.Text(), nullable=False),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("mode", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("report", sa.Text(), nullable=False),
    )
    op.create_table(
        "enrich_cache",
        sa.Column("key", sa.Text(), primary_key=True),
        sa.Column("ts", TS, nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
    )
    op.create_table(
        "enrich_calls",
        sa.Column("service", sa.Text(), nullable=False),
        sa.Column("ts", TS, nullable=False),
    )
    op.create_index("idx_enrich_calls", "enrich_calls", ["service", "ts"])
    op.create_table(
        "agents",
        sa.Column("agent_id", sa.Text(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("host", sa.Text(), nullable=False),
        sa.Column("scopes", sa.Text(), nullable=False),
        sa.Column("token_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("created", TS, nullable=False),
        sa.Column("last_seen", TS),
        sa.Column("revoked", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    for table in (
        "agents",
        "enrich_calls",
        "enrich_cache",
        "incident_reports",
        "incident_state",
        "response_actions",
        "events",
        "alerts",
    ):
        op.drop_table(table)
