"""Reports newly opened listening TCP ports."""

import psutil

from agent.events import make_event

LOOPBACK = {"127.0.0.1", "::1"}


def _process_name(pid) -> str:
    if not pid:
        return "unknown"
    try:
        return psutil.Process(pid).name()
    except psutil.Error:
        return "unknown"


class ListenPortCollector:
    def __init__(self, host: str):
        self.host = host
        self._seen: set | None = None
        self._warned = False

    def _listeners(self) -> dict | None:
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            if not self._warned:
                print(
                    "[warn] Not allowed to list network connections; run as administrator for this check."
                )
                self._warned = True
            return None
        found = {}
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                found[(conn.laddr.ip, conn.laddr.port)] = conn.pid
        return found

    def poll(self) -> list[dict]:
        current = self._listeners()
        if current is None:
            return []
        if self._seen is None:
            self._seen = set(current)
            return []
        events = []
        for (ip, port), pid in current.items():
            if (ip, port) in self._seen:
                continue
            events.append(
                make_event(
                    "listen_port_new",
                    self.host,
                    {
                        "address": ip,
                        "port": port,
                        "process": _process_name(pid),
                        "exposed": ip not in LOOPBACK,
                    },
                )
            )
        self._seen = set(current)
        return events
