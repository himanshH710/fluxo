"""Read-only tool: list running processes (name, PID, user)."""

import psutil

MAX_RESULTS = 50


def list_processes(name_contains: str = "") -> list[dict]:
    needle = name_contains.lower()
    found = []
    for proc in psutil.process_iter(["pid", "name", "username"]):
        info = proc.info
        name = info.get("name") or ""
        if needle and needle not in name.lower():
            continue
        found.append({"pid": info["pid"], "name": name, "user": info.get("username")})
    found.sort(key=lambda p: p["name"].lower())
    return found[:MAX_RESULTS]
