# ADR-003: Storage on SQLite and PostgreSQL

## Status
Accepted

## Context
Fluxo needs to store events, alerts, incidents, agents, enrichment cache, and response actions. Initially it used ad-hoc dictionaries and raw SQLite. We needed a single storage interface that works on both SQLite (default, single local file) and PostgreSQL (for the server platform phase).

## Decision
Rebuild storage on SQLAlchemy with one schema definition (`core/store/schema.py`):
- `BigId` type: BIGSERIAL on PostgreSQL, INTEGER on SQLite
- `Timestamp` type: Float(53) double precision for microsecond accuracy
- Versioned migrations with Alembic for PostgreSQL (`migrations/`)
- Old SQLite files upgraded in place (missing columns and indexes added automatically)
- Schema mode: "migrate" for PostgreSQL, "create_all" for SQLite

## Consequences
- All storage goes through `core/store/db.py` — nothing outside the storage module changed
- Same code runs on SQLite and PostgreSQL
- Alembic migrations ensure schema versioning
- Whole test suite passes on both databases (CI runs both)
- Tests are isolated from the real `data/fluxo.db`

## Related
- `core/store/db.py` — storage functions
- `core/store/schema.py` — schema definition
- `core/store/migrate.py` — Alembic migration runner
- `migrations/` — migration versions
- `tests/test_store.py` — storage tests including cross-database parity
