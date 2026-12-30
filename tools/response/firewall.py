"""Block / unblock an IP in Windows Firewall (inbound and outbound).

Needs an administrator PowerShell. Arguments are passed as a list (never through
a shell), the IP is parsed and re-validated here as a second line of defence, and
rule names contain only the IP, so nothing the AI writes reaches the command line.
"""

import ipaddress
import subprocess  # nosec B404 - required to run netsh for Windows Firewall rules
import sys

from core.store.db import add_action, mark_undone


def _clean(value, limit: int = 200) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value or ""))[:limit]


def _run(args: list[str]):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        shell=False,
    )  # nosec B603 - runs netsh with list args (shell=False), IP validated before use


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def _rule_names(addr) -> list[str]:
    safe = str(addr).replace(":", "_")
    return [f"Fluxo-block-in-{safe}", f"Fluxo-block-out-{safe}"]


def _netsh(runner, *parts):
    return runner(["netsh", "advfirewall", "firewall", *parts])


def _exists(runner, name: str) -> bool:
    return _netsh(runner, "show", "rule", f"name={name}").returncode == 0


def _preflight(platform, admin):
    if (platform or sys.platform) != "win32":
        return {"status": "error", "reason": "firewall actions only work on Windows"}
    if not (is_admin() if admin is None else admin):
        return {
            "status": "error",
            "reason": "needs an administrator PowerShell (right-click PowerShell, Run as administrator)",
        }
    return None


def block_ip(ip: str, reason: str = "", *, runner=None, platform=None, admin=None) -> dict:
    runner = runner or _run
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return {"status": "error", "reason": "not a valid IP address"}
    if not addr.is_global:
        return {
            "status": "error",
            "reason": "refusing to block a private, local or reserved address",
        }
    problem = _preflight(platform, admin)
    if problem:
        return problem

    names = _rule_names(addr)
    if all(_exists(runner, n) for n in names):
        return {"status": "ok", "blocked": str(addr), "note": "already blocked"}

    created = []
    for direction, name in zip(("in", "out"), names):
        if _exists(runner, name):
            continue
        result = _netsh(
            runner,
            "add",
            "rule",
            f"name={name}",
            f"dir={direction}",
            "action=block",
            f"remoteip={addr}",
            "enable=yes",
            "profile=any",
        )
        if result.returncode != 0:
            for done in created:  # roll back so we never leave a half-applied block
                _netsh(runner, "delete", "rule", f"name={done}")
            return {
                "status": "error",
                "reason": f"netsh failed: {_clean(result.stdout or result.stderr, 160)}",
            }
        created.append(name)
    if not all(_exists(runner, n) for n in names):
        return {
            "status": "error",
            "reason": "the firewall rule could not be verified after creation",
        }

    action_id = add_action("block_ip", str(addr), {"reason": _clean(reason)})
    return {"status": "ok", "blocked": str(addr), "journal_id": action_id, "undo": "unblock_ip"}


def unblock_ip(ip: str, *, runner=None, platform=None, admin=None) -> dict:
    runner = runner or _run
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return {"status": "error", "reason": "not a valid IP address"}
    problem = _preflight(platform, admin)
    if problem:
        return problem

    removed = 0
    for name in _rule_names(addr):
        result = _netsh(runner, "delete", "rule", f"name={name}")
        if result.returncode == 0:
            removed += 1
        elif "no rules match" not in (result.stdout or result.stderr or "").lower():
            return {
                "status": "error",
                "reason": f"netsh failed: {_clean(result.stdout or result.stderr, 160)}",
            }
    mark_undone("block_ip", str(addr))
    return {"status": "ok", "unblocked": str(addr), "rules_removed": removed}


def describe_block(ip: str, reason: str = "") -> str:
    return f"AI's stated reason: {_clean(reason, 150) or '(none given)'}. Blocks this address in both directions."
