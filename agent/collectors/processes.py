"""Reports newly started processes. Name and path only: command lines are never
collected because they often contain passwords and tokens."""

import psutil

from agent.events import make_event


class ProcessCollector:
    def __init__(self, host: str):
        self.host = host
        self._seen: set | None = None

    def poll(self) -> list[dict]:
        current = {}
        for proc in psutil.process_iter(["pid", "name", "exe", "username", "create_time"]):
            info = proc.info
            current[(info["pid"], info.get("create_time"))] = info

        if self._seen is None:
            self._seen = set(current)
            return []

        events = []
        for key, info in current.items():
            if key in self._seen:
                continue
            events.append(
                make_event(
                    "process_start",
                    self.host,
                    {
                        "pid": info["pid"],
                        "name": info.get("name") or "?",
                        "exe": info.get("exe") or "",
                        "user": info.get("username") or "",
                    },
                )
            )
        self._seen = set(current)
        return events
