"""Optional: failed Windows logons (event 4625). Needs an administrator PowerShell."""

import re
import subprocess  # nosec B404 - required to run wevtutil for Windows event logs
import sys
import xml.etree.ElementTree as ET  # nosec B405 - parses trusted wevtutil XML output
from datetime import UTC, datetime

from agent.events import make_event

QUERY = [
    "wevtutil",
    "qe",
    "Security",
    "/q:*[System[(EventID=4625)]]",
    "/c:100",
    "/rd:true",
    "/f:xml",
]
_TIME = re.compile(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_time(text: str) -> float | None:
    m = _TIME.match(text or "")
    if not m:
        return None
    micro = int((m.group(3) or "0")[:6].ljust(6, "0"))
    dt = datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}").replace(microsecond=micro, tzinfo=UTC)
    return dt.timestamp()


def parse_failed_logons(xml_text: str) -> list[dict]:
    """Turn wevtutil XML output into (ts, user, ip, logon_type) dicts, oldest first."""
    body = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    root = ET.fromstring(f"<Events>{body}</Events>")  # nosec B314 - parses trusted wevtutil XML output
    found = []
    for event in root:
        if _local(event.tag) != "Event":
            continue
        ts, data = None, {}
        for el in event.iter():
            name = _local(el.tag)
            if name == "TimeCreated":
                ts = _parse_time(el.attrib.get("SystemTime", ""))
            elif name == "Data" and "Name" in el.attrib:
                data[el.attrib["Name"]] = (el.text or "").strip()
        if ts is None:
            continue
        found.append(
            {
                "ts": ts,
                "user": data.get("TargetUserName", "?"),
                "ip": data.get("IpAddress", "-"),
                "logon_type": data.get("LogonType", "?"),
            }
        )
    return sorted(found, key=lambda e: e["ts"])


def _default_runner():
    return subprocess.run(
        QUERY, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )  # nosec B603 - runs wevtutil with list args (shell=False), trusted system command


class FailedLogonCollector:
    def __init__(self, host: str, runner=None):
        self.host = host
        self._runner = runner
        self._last_ts: float | None = None
        self._warned = False

    def _warn(self, message: str) -> None:
        if not self._warned:
            print(f"[warn] failed-logon check disabled: {message}")
            self._warned = True

    def poll(self) -> list[dict]:
        runner = self._runner
        if runner is None:
            if sys.platform != "win32":
                self._warn("only available on Windows")
                return []
            runner = _default_runner
        result = runner()
        if result.returncode != 0:
            self._warn("could not read the Security log. Open PowerShell as administrator.")
            return []
        try:
            entries = parse_failed_logons(result.stdout)
        except ET.ParseError:
            self._warn("unexpected log format")
            return []

        if self._last_ts is None:
            self._last_ts = max((e["ts"] for e in entries), default=0.0)
            return []
        fresh = [e for e in entries if e["ts"] > self._last_ts]
        if fresh:
            self._last_ts = max(e["ts"] for e in fresh)
        return [
            make_event(
                "failed_logon",
                self.host,
                {"user": e["user"], "ip": e["ip"], "logon_type": e["logon_type"]},
                ts=e["ts"],
            )
            for e in fresh
        ]
