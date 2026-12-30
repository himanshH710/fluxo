"""Reports NEW startup entries (programs that run at logon): registry Run keys and
Startup folders. Windows only. Only the program path is kept, never its arguments."""

import os
import re
import sys
from pathlib import Path

from agent.events import make_event

RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]
_QUOTED = re.compile(r'^\s*"([^"]+)"')
_BARE = re.compile(r"^\s*(\S+?\.(?:exe|bat|cmd|ps1|vbs|js|lnk|dll|com|scr))", re.IGNORECASE)


def parse_target(command: str) -> tuple[str, bool]:
    """('C:\\path\\app.exe', has_arguments) from a startup command line."""
    command = os.path.expandvars(command.strip())
    match = _QUOTED.match(command) or _BARE.match(command)
    if match:
        target = match.group(1)
        return target, len(command) > match.end() and bool(command[match.end() :].strip(' "'))
    parts = command.split(None, 1)
    return (parts[0] if parts else ""), len(parts) > 1


def _default_reader() -> dict[tuple[str, str], str]:
    """{(location, name): command} for every startup entry we know how to read."""
    if sys.platform != "win32":
        return {}
    import winreg

    entries: dict[tuple[str, str], str] = {}
    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    for hive_name, path in RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive_name], path, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    entries[(f"{hive_name}\\{path.split(chr(92))[-1]}", name)] = str(value)
                    index += 1
        except OSError:
            continue
    folders = {
        "user Startup folder": Path(os.environ.get("APPDATA", ""))
        / r"Microsoft\Windows\Start Menu\Programs\Startup",
        "all-users Startup folder": Path(os.environ.get("PROGRAMDATA", ""))
        / r"Microsoft\Windows\Start Menu\Programs\StartUp",
    }
    for label, folder in folders.items():
        if folder.is_dir():
            for item in folder.iterdir():
                if item.name.lower() != "desktop.ini":
                    entries[(label, item.name)] = str(item)
    return entries


class StartupEntryCollector:
    def __init__(self, host: str, reader=None):
        self.host = host
        self._reader = reader or _default_reader
        self._seen: set | None = None

    def poll(self) -> list[dict]:
        current = self._reader()
        keys = {(loc, name, cmd) for (loc, name), cmd in current.items()}
        if self._seen is None:
            self._seen = keys
            return []
        events = []
        for loc, name, command in sorted(keys - self._seen):
            target, has_args = parse_target(command)
            events.append(
                make_event(
                    "startup_entry_new",
                    self.host,
                    {"location": loc, "name": name, "target": target, "has_args": has_args},
                )
            )
        self._seen = keys
        return events
