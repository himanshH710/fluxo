"""Reports newly connected removable drives. No volume labels or file names are read."""

import psutil

from agent.events import make_event


def _default_lister() -> list[dict]:
    drives = []
    for part in psutil.disk_partitions(all=False):
        opts = (part.opts or "").lower()
        mount = part.mountpoint or ""
        if "removable" in opts or mount.startswith(("/media/", "/run/media/")):
            drives.append(
                {"device": part.device, "mountpoint": mount, "fstype": part.fstype or "?"}
            )
    return drives


class UsbCollector:
    def __init__(self, host: str, lister=None):
        self.host = host
        self._lister = lister or _default_lister
        self._seen: set | None = None

    def poll(self) -> list[dict]:
        current = {d["device"]: d for d in self._lister()}
        if self._seen is None:
            self._seen = set(current)
            return []
        events = [
            make_event(
                "usb_device_new", self.host, {"mountpoint": d["mountpoint"], "fstype": d["fstype"]}
            )
            for device, d in sorted(current.items())
            if device not in self._seen
        ]
        self._seen = set(current)
        return events
