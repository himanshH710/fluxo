"""Run the whole suite against SQLite (default) or PostgreSQL.

    python -m pytest tests -q                                   # SQLite
    $env:FLUXO_TEST_PG_URL = "postgresql+psycopg://user:password@localhost:5432/fluxo_test"
    python -m pytest tests -q                                   # PostgreSQL

With PostgreSQL every test gets its own empty schema, created before and dropped after, so
tests cannot see each other's data.
"""

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from core.store import db


def wipe_database() -> None:
    """Empty every table (keeps the schema). For tests that need a clean slate several times."""
    from core.store.schema import metadata

    with db.get_engine().begin() as conn:
        for table in reversed(metadata.sorted_tables):
            conn.execute(table.delete())


PG_URL = os.getenv("FLUXO_TEST_PG_URL", "").strip()


def using_postgres() -> bool:
    return bool(PG_URL)


@pytest.fixture(autouse=True)
def _storage_backend(monkeypatch, tmp_path):
    # Every test gets its own throw-away database. Tests must never touch the real data/fluxo.db.
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "test_fluxo.db"))
    monkeypatch.delenv("FLUXO_DB_URL", raising=False)
    if not PG_URL:
        yield
        db.dispose_engines()
        return
    schema = "t_" + uuid.uuid4().hex[:12]
    admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    url = make_url(PG_URL).update_query_dict({"options": f"-csearch_path={schema}"})
    monkeypatch.setenv("FLUXO_DB_URL", url.render_as_string(hide_password=False))
    monkeypatch.setenv("FLUXO_SCHEMA_MODE", "create_all")  # fast; migrations have their own tests
    yield
    db.dispose_engines()
    with admin.connect() as conn:
        conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
    admin.dispose()
