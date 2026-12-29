"""Suricata EVE JSON alert tailer.

Suricata writes alerts as one JSON object per line in its EVE log
(typically /var/log/suricata/eve.json). This collector tails that file,
remembers the last byte offset, and emits Fluxo suricata_alert events.
Runs on Linux (WSL2 or native); no-op on Windows.
"""

import json
import os
import sys
from datetime import datetime, timezone

from agent.events import make_event

DEFAULT_PATHS = ["/var/log/suricata/eve.json", "/var/log/suricata/eve.jsonl"]


def _parse_ts(text: str | None) -> float | None:
    if not text:
        return None
    try:
        # Suricata timestamps look like 2026-12-30T10:00:00.123456+0000
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


class SuricataCollector:
    """Tails a Suricata EVE JSON log and emits suricata_alert events."""

    def __init__(self, host: str, eve_path: str | None = None):
        self.host = host
        self.path = eve_path or self._find_eve_log()
        self._offset: int | None = None
        self._warned = False

    def _find_eve_log(self) -> str | None:
        for path in DEFAULT_PATHS:
            if os.path.exists(path) and os.access(path, os.R_OK):
                return path
        return None

    def _warn(self, message: str) -> None:
        if not self._warned:
            print(f"[warn] Suricata check disabled: {message}")
            self._warned = True

    def poll(self) -> list[dict]:
        if not self.path:
            if not self._warned:
                self._warn("no readable Suricata EVE log found (e.g. /var/log/suricata/eve.json)")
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
                    # First poll: start from the end so we only see new alerts.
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
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("event_type") != "alert":
                continue
            alert = record.get("alert", {}) or {}
            events.append(
                make_event(
                    "suricata_alert",
                    self.host,
                    {
                        "signature": alert.get("signature", ""),
                        "category": alert.get("category", ""),
                        "severity": str(alert.get("severity", "")),
                        "signature_id": alert.get("signature_id"),
                        "src_ip": record.get("src_ip", ""),
                        "src_port": record.get("src_port"),
                        "dst_ip": record.get("dest_ip", ""),
                        "dst_port": record.get("dest_port"),
                        "proto": record.get("proto", ""),
                    },
                    ts=_parse_ts(record.get("timestamp")),
                )
            )

        return events
