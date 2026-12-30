"""Minimal .env loader (no extra library). Existing environment variables win."""

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_env(path: str | Path | None = None) -> list[str]:
    env_path = Path(path) if path else PROJECT_ROOT / ".env"
    if not env_path.exists():
        return []
    loaded = []
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and value and key not in os.environ:  # blank values are ignored
            os.environ[key] = value
            loaded.append(key)
    return loaded


def looks_like_placeholder(value: str) -> bool:
    """True for text such as '<your key>' or a value with spaces/quotes: never a real API key."""
    return any(ch.isspace() or ch in "<>\"'" for ch in value)


def placeholder_keys() -> list[str]:
    """Names of *_API_KEY variables that still hold placeholder text."""
    return sorted(
        name
        for name, value in os.environ.items()
        if name.endswith("_API_KEY") and value and looks_like_placeholder(value)
    )
