"""Hash a local file (read-only). The file itself never leaves this machine."""

import hashlib
import os

MAX_BYTES = 100 * 1024 * 1024


def sha256_file(path: str) -> str | None:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None
