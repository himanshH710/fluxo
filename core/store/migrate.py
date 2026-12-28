"""Apply database migrations.

    python -m core.store.migrate upgrade     bring the database to the latest version
    python -m core.store.migrate current     show the version it is at
    python -m core.store.migrate history     list the known versions
"""

import sys

from alembic import command
from alembic.config import Config
from sqlalchemy.engine import Engine

from core.store.db import PROJECT_ROOT


def _config(connection=None) -> Config:
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    if connection is not None:
        config.attributes["connection"] = connection
    return config


def upgrade(engine: Engine, revision: str = "head") -> None:
    with engine.begin() as connection:
        command.upgrade(_config(connection), revision)


def downgrade(engine: Engine, revision: str = "base") -> None:
    with engine.begin() as connection:
        command.downgrade(_config(connection), revision)


def main(argv=None) -> int:
    from core.store.db import get_engine

    action = (argv if argv is not None else sys.argv[1:] or ["current"])[0]
    engine = get_engine()
    if action == "upgrade":
        upgrade(engine)
        print("Database is up to date.")
    elif action == "current":
        with engine.connect() as connection:
            command.current(_config(connection), verbose=False)
    elif action == "history":
        command.history(_config())
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
