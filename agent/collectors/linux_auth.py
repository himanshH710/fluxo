"""Failed SSH logons from /var/log/auth.log (Linux).

Reads the auth log incrementally, remembers the last byte offset, and emits
failed_logon events for sshd authentication failures. Runs on WSL2 or native
Linux; no-op on Windows.
"""

import os
import re
import sys

from agent.events import make_event

# /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL/CentOS)
CANDIDATE_PATHS = ["/var/log/auth.log", "/var/log/authlog", "/var/log/secure"]

_FAILED = re.compile(
    r"Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+([\d.]+)\s+port\s+\d+\s+ssh"
)
_ACCEPTED = re.compile(r"Accepted\s+(?:password|publickey)\s+for\s+\S+\s+from\s+([\d.]+)")


def _find_auth_log() -> str | None:
    for path in CANDIDATE_PATHS:
        if os.path.exists(path) and os.access(path, os.R_OK):
            return path
    return None


class LinuxAuthLogCollector:
    """Tails the Linux auth log and emits failed_logon events."""

    def __init__(self, host: str, log_path: str | None = None):
        self.host = host
        self.path = log_path or _find_auth_log()
        self._offset: int | None = None
        self._warned = False

    def _warn(self, message: str) -> None:
        if not self._warned:
            print(f"[warn] Linux auth-log check disabled: {message}")
            self._warned = True

    def poll(self) -> list[dict]:
        if not self.path:
            if not self._warned:
                self._warn("no readable auth log found (/var/log/auth.log or /var/log/secure)")
            return []

        try:
            size = os.path.getsize(self.path)
        except OSError:
            if not self._warned:
                self._warn(f"cannot stat {self.path}")
            return []

        events: list[dict] = []

        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                if self._offset is None:
                    # First poll: start from the end so we only see new entries.
                    self._offset = size
                    return []

                f.seek(self._offset)
                data = f.read()
                self._offset = f.tell()
        except OSError as e:
            if not self._warned:
                self._warn(f"cannot read {self.path}: {e}")
            return []

        if not data:
            return []

        for line in data.splitlines():
            line = line.strip()
            if not line:
                continue
            m = _FAILED.search(line)
            if not m:
                continue
            user, ip = m.group(1), m.group(2)
            # Extract a timestamp if present (auth.log lines start with "MMM DD HH:MM:SS").
            ts = None
            time_m = re.match(r"^(\w+\s+\d+\s+\d+:\d+:\d+)", line)
            if time_m:
                from datetime import datetime

                year = datetime.now().year
                try:
                    dt = datetime.strptime(f"{year} {time_m.group(1)}", "%Y %b %d %H:%M:%S")
                    ts = dt.timestamp()
                except ValueError:
                    pass
            events.append(
                make_event(
                    "failed_logon",
                    self.host,
                    {"user": user, "ip": ip, "logon_type": "ssh"},
                    ts=ts,
                )
            )

        return events
