"""Reports unusually large bursts of OUTBOUND data (possible exfiltration).

Compares the bytes sent since the last check with a slowly adapting baseline. A spike
must be both large in absolute terms (FLUXO_EXFIL_MIN_MB, default 50 MB) and far above
normal. It cannot say WHICH program sent the data; correlation with other alerts does that.
"""

import os
import time

import psutil

from agent.events import make_event


def _default_counter() -> int:
    return int(psutil.net_io_counters().bytes_sent)


class OutboundVolumeCollector:
    def __init__(
        self,
        host: str,
        counter=None,
        clock=time.monotonic,
        min_bytes: int | None = None,
        factor: float = 8.0,
    ):
        self.host = host
        self._counter = counter or _default_counter
        self._clock = clock
        self.min_bytes = (
            min_bytes
            if min_bytes is not None
            else int(float(os.getenv("FLUXO_EXFIL_MIN_MB", "50")) * 1024 * 1024)
        )
        self.factor = factor
        self._last_total: int | None = None
        self._last_time = 0.0
        self._baseline = 0.0  # bytes per second

    def poll(self) -> list[dict]:
        total, now = self._counter(), self._clock()
        if (
            self._last_total is None or total < self._last_total
        ):  # first poll, or counters were reset
            self._last_total, self._last_time = total, now
            return []
        delta, seconds = total - self._last_total, max(now - self._last_time, 0.5)
        self._last_total, self._last_time = total, now
        rate = delta / seconds

        events = []
        floor = max(self._baseline, 50_000.0)  # never treat a quiet line as a tiny baseline
        if delta >= self.min_bytes and rate >= self.factor * floor:
            events.append(
                make_event(
                    "outbound_spike",
                    self.host,
                    {
                        "mb_sent": round(delta / 1e6, 1),
                        "seconds": round(seconds, 1),
                        "mbps": round(rate * 8 / 1e6, 2),
                        "baseline_mbps": round(self._baseline * 8 / 1e6, 3),
                    },
                )
            )
        # Learn from normal traffic; a spike may only nudge the baseline, so it cannot hide the next one.
        capped = min(rate, max(self._baseline * 4, 100_000.0))
        self._baseline = capped if self._baseline == 0 else 0.9 * self._baseline + 0.1 * capped
        return events
