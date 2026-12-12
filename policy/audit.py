"""Append-only, tamper-evident audit log.

Each record stores the hash of the previous record, forming a chain.
If anyone edits or deletes a line, verify() fails.
"""

import hashlib
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(record: dict) -> str:
    body = json.dumps(record, sort_keys=True, default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path = "logs/audit.jsonl"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    last = json.loads(line)["hash"]
        return last

    def log(self, event: str, **fields) -> None:
        with self._lock:
            record = {"ts": time.time(), "event": event, **fields, "prev": self._last}
            record["hash"] = _digest(record)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            self._last = record["hash"]

    def verify(self) -> bool:
        """Return True if the whole chain is intact."""
        if not self.path.exists():
            return True
        prev = GENESIS
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                claimed = record.pop("hash")
                if record.get("prev") != prev or _digest(record) != claimed:
                    return False
                prev = claimed
        return True
