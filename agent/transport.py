"""Send agent events to the Fluxo server reliably.

Events are written to a local spool file first, so nothing is lost while the server is
unreachable. Delivery is in order, in batches, with exponential backoff. The token is sent
only in the Authorization header. Plain HTTP is refused unless the server is on this machine.
"""

import ipaddress
import json
import os
import time
from pathlib import Path
from urllib.parse import urlparse

import requests

from core.schema import to_normalized


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Transport:
    def __init__(
        self,
        base_url: str,
        token: str,
        spool_path,
        batch_size: int = 200,
        timeout: float = 10.0,
        session=None,
        allow_insecure: bool = False,
        clock=time.monotonic,
        max_spool: int = 10_000,
        warn=print,
    ):
        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("server address must look like https://host:port")
        if parsed.scheme == "http" and not _is_loopback(parsed.hostname) and not allow_insecure:
            raise ValueError(
                "refusing to send the token over plain HTTP to another machine; use https:// "
                "(or pass --allow-insecure-http for a throw-away lab)"
            )
        if not token:
            raise ValueError("an agent token is required")
        self.url = base_url.rstrip("/") + "/v1/events"
        self._headers = {"Authorization": f"Bearer {token}", "User-Agent": "fluxo-agent/0.1"}
        self.spool = Path(spool_path)
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.batch_size, self.timeout, self.max_spool = batch_size, timeout, max_spool
        self._session = session or requests.Session()
        self._clock, self._warn = clock, warn
        self._failures, self._next_attempt = 0, 0.0
        self.auth_failed = False
        self._dropped_warned = False

    # ------------------------------------------------------------------ spool
    def _read(self) -> list[str]:
        if not self.spool.exists():
            return []
        return [
            line for line in self.spool.read_text(encoding="utf-8").splitlines() if line.strip()
        ]

    def _write(self, lines: list[str]) -> None:
        tmp = self.spool.with_suffix(self.spool.suffix + ".tmp")
        tmp.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        os.replace(tmp, self.spool)

    def pending(self) -> int:
        return len(self._read())

    def enqueue(self, events: list[dict]) -> None:
        lines = self._read()
        for event in events:
            try:
                lines.append(json.dumps(to_normalized(event)))
            except (KeyError, ValueError) as e:
                self._warn(f"[warn] skipped an event that cannot be sent ({type(e).__name__})")
        if len(lines) > self.max_spool:
            if not self._dropped_warned:
                self._warn(
                    f"[warn] spool is full ({self.max_spool} events): dropping the oldest events"
                )
                self._dropped_warned = True
            lines = lines[-self.max_spool :]
        self._write(lines)

    # ------------------------------------------------------------------- send
    def _back_off(self, seconds: float | None = None) -> None:
        self._failures += 1
        delay = seconds if seconds is not None else min(60.0, 2.0 ** (self._failures - 1))
        self._next_attempt = self._clock() + delay

    def flush(self) -> dict:
        """Try to deliver everything in the spool. Returns {status, sent, rejected, pending}."""
        sent = rejected = 0
        if self._clock() < self._next_attempt:
            return {"status": "backoff", "sent": 0, "rejected": 0, "pending": self.pending()}
        while True:
            lines = self._read()
            if not lines:
                return {"status": "ok", "sent": sent, "rejected": rejected, "pending": 0}
            batch, events = lines[: self.batch_size], []
            for line in lines[: self.batch_size]:
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass  # a corrupt spool line is dropped with its batch
            try:
                response = self._session.post(
                    self.url, json={"events": events}, headers=self._headers, timeout=self.timeout
                )
            except Exception as e:  # noqa: BLE001 - any network failure means "try later"
                self._back_off()
                return {
                    "status": "offline",
                    "sent": sent,
                    "rejected": rejected,
                    "pending": len(lines),
                    "error": type(e).__name__,
                }
            code = response.status_code
            if code == 200:
                body = response.json()
                self._write(lines[len(batch) :])
                sent += body.get("accepted", 0) + body.get("duplicates", 0)
                rejected += body.get("rejected_count", 0)
                if body.get("rejected_count"):
                    reasons = "; ".join(sorted({r["reason"] for r in body.get("rejected", [])})[:3])
                    self._warn(
                        f"[warn] server rejected {body['rejected_count']} event(s): {reasons}"
                    )
                self._failures, self.auth_failed = 0, False
            elif code in (401, 403):
                if not self.auth_failed:
                    self._warn(
                        f"[warn] the server refused the token (HTTP {code}). Events stay in the spool until it is fixed."
                    )
                self.auth_failed = True
                self._back_off(60.0)
                return {
                    "status": "auth_failed",
                    "sent": sent,
                    "rejected": rejected,
                    "pending": len(lines),
                }
            elif code == 429:
                self._back_off(float(response.headers.get("Retry-After", 30)))
                return {
                    "status": "backoff",
                    "sent": sent,
                    "rejected": rejected,
                    "pending": len(lines),
                }
            elif code in (400, 413, 422):
                if len(events) > 1:
                    self.batch_size = max(
                        1, len(events) // 2
                    )  # too big for the server: halve and retry
                    continue
                self._write(lines[1:])
                rejected += 1
                self._warn(f"[warn] dropped one event the server cannot accept (HTTP {code})")
            else:
                self._back_off()
                return {
                    "status": "offline",
                    "sent": sent,
                    "rejected": rejected,
                    "pending": len(lines),
                    "error": f"HTTP {code}",
                }
