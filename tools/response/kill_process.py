"""Stop a process by PID, with protections the AI cannot talk its way around."""

import os
from datetime import datetime

import psutil

from core.store.db import add_action

PROTECTED_NAMES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "ollama.exe",
}


def _clean(value, limit: int = 80) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value or ""))[:limit]


def kill_process(pid: int) -> dict:
    try:
        proc = psutil.Process(pid)
        name = proc.name()
    except psutil.NoSuchProcess:
        return {"status": "error", "reason": "no such process"}
    except psutil.AccessDenied:
        return {"status": "error", "reason": "access denied while inspecting the process"}

    if name.lower() in PROTECTED_NAMES:
        return {
            "status": "error",
            "reason": f"{_clean(name)} is a protected system or Fluxo process",
        }
    me = psutil.Process(os.getpid())
    if pid == me.pid or pid in {p.pid for p in me.parents()}:
        return {"status": "error", "reason": "that is Fluxo itself or the terminal running it"}

    try:
        proc.terminate()  # polite request first; we never escalate to a hard kill
        _gone, alive = psutil.wait_procs([proc], timeout=3)
    except psutil.NoSuchProcess:
        return {"status": "error", "reason": "the process ended before it could be stopped"}
    except psutil.AccessDenied:
        return {
            "status": "error",
            "reason": "access denied (an administrator shell is needed for this process)",
        }
    if alive:
        return {"status": "error", "reason": "the process did not exit after a stop request"}

    action_id = add_action(
        "kill_process", f"{_clean(name)} (pid {pid})", {"pid": pid, "name": _clean(name)}
    )
    return {
        "status": "ok",
        "stopped": _clean(name),
        "pid": pid,
        "journal_id": action_id,
        "undo": "none",
    }


def describe_kill(pid: int) -> str:
    try:
        proc = psutil.Process(pid)
        started = datetime.fromtimestamp(proc.create_time()).strftime("%H:%M:%S")
        return f"PID {pid} is {_clean(proc.name())} (user {_clean(proc.username())}, started {started})"
    except psutil.Error:
        return f"PID {pid}: details unavailable"
