"""Quarantine a file by moving it out of the watched folder and renaming it so it
cannot be run. Only files inside the allowed folders (policy/allowlist.yaml)."""

import json
import os
import shutil
import time
from pathlib import Path

from core.enrich.hashing import sha256_file
from core.store.db import add_action, get_action, set_action_status
from policy.gate import PROJECT_ROOT, load_quarantine_roots

QUARANTINE_DIR = PROJECT_ROOT / "data" / "quarantine"


def _inside(path: Path, roots: list[Path]) -> bool:
    return any(path.is_relative_to(root) for root in roots)


def quarantine_file(path: str, *, roots=None, quarantine_dir=None) -> dict:
    roots = roots if roots is not None else load_quarantine_roots()
    quarantine_dir = Path(quarantine_dir) if quarantine_dir else QUARANTINE_DIR
    candidate = PROJECT_ROOT / path
    if os.path.islink(candidate):
        return {"status": "error", "reason": "refusing to quarantine a symbolic link"}
    target = candidate.resolve()
    if not _inside(target, roots):
        return {"status": "error", "reason": "path is outside the allowed quarantine folders"}
    if not target.is_file():
        return {"status": "error", "reason": "file not found"}

    digest = sha256_file(str(target))
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    stored = (
        quarantine_dir / f"{int(time.time())}_{(digest or 'nohash')[:8]}_{target.name}.quarantined"
    )
    try:
        shutil.move(str(target), str(stored))
    except OSError as e:
        return {"status": "error", "reason": f"could not move the file ({type(e).__name__})"}
    action_id = add_action(
        "quarantine_file",
        str(target),
        {"original": str(target), "stored": str(stored), "sha256": digest},
    )
    return {
        "status": "ok",
        "quarantined": target.name,
        "journal_id": action_id,
        "sha256": digest,
        "undo": "restore_file",
    }


def restore_file(action_id: int, *, roots=None) -> dict:
    roots = roots if roots is not None else load_quarantine_roots()
    row = get_action(action_id)
    if row is None or row["action"] != "quarantine_file":
        return {"status": "error", "reason": "no quarantine action with that id"}
    if row["status"] != "active":
        return {"status": "error", "reason": f"that action is already {row['status']}"}
    detail = json.loads(row["detail"])
    stored, original = Path(detail["stored"]), Path(detail["original"])
    if not stored.is_file():
        return {"status": "error", "reason": "the quarantined file is missing"}
    if not _inside(original.resolve(), roots):
        return {"status": "error", "reason": "the original location is no longer an allowed folder"}
    if original.exists():
        return {
            "status": "error",
            "reason": "a file already exists at the original location; not overwriting",
        }
    original.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(stored), str(original))
    set_action_status(action_id, "undone")
    return {"status": "ok", "restored": original.name}
