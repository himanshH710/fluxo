"""File integrity monitoring by polling one folder (no extra libraries needed)."""

import hashlib
import os
from pathlib import Path

from agent.events import make_event

MAX_HASH_BYTES = 5 * 1024 * 1024
MAX_EVENTS_PER_POLL = 500


def _sha256(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


class FileWatcher:
    """First poll records a baseline and returns nothing. Later polls report changes."""

    def __init__(self, root: str | Path, host: str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.host = host
        self._state: dict | None = None

    def _scan(self) -> dict[str, tuple[int, int]]:
        found = {}
        for dirpath, _dirs, files in os.walk(self.root):
            for name in files:
                full = Path(dirpath) / name
                try:
                    st = full.stat()
                except OSError:
                    continue
                found[str(full.relative_to(self.root))] = (st.st_size, st.st_mtime_ns)
        return found

    def _event(self, kind: str, rel: str, sha: str | None, **extra) -> dict:
        data = {"root": str(self.root), "path": rel, "sha256": sha[:16] if sha else None, **extra}
        return make_event(kind, self.host, data)

    def poll(self) -> list[dict]:
        current = self._scan()
        if self._state is None:
            self._state = {
                rel: {"sig": sig, "sha": _sha256(self.root / rel)} for rel, sig in current.items()
            }
            return []

        events, new_state = [], {}
        for rel, sig in current.items():
            previous = self._state.get(rel)
            if previous is None:
                sha = _sha256(self.root / rel)
                new_state[rel] = {"sig": sig, "sha": sha}
                events.append(self._event("file_created", rel, sha))
            elif previous["sig"] != sig:
                sha = _sha256(self.root / rel)
                new_state[rel] = {"sig": sig, "sha": sha}
                old = previous["sha"][:16] if previous["sha"] else None
                events.append(self._event("file_modified", rel, sha, old_sha256=old))
            else:
                new_state[rel] = previous
        for rel in self._state.keys() - current.keys():
            events.append(self._event("file_deleted", rel, None))
        self._state = new_state
        return events[:MAX_EVENTS_PER_POLL]
