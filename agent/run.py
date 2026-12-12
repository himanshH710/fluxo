"""Fluxo endpoint agent: collect events, run detection rules, store alerts.

Run from the project root:  python -m agent.run
"""

import argparse
import socket
import time
from pathlib import Path

from agent.collectors.auth_logs import FailedLogonCollector
from agent.collectors.network import ListenPortCollector
from agent.collectors.processes import ProcessCollector
from agent.fim import FileWatcher
from core.detection.engine import DetectionEngine, load_rules
from core.store.db import PROJECT_ROOT, add_alert, add_events, prune_events


def run_cycle(collectors: list, engine: DetectionEngine) -> tuple[list, list]:
    """Poll every collector once, store events, run rules, store alerts."""
    events = []
    for collector in collectors:
        try:
            events.extend(collector.poll())
        except Exception as e:  # one broken collector must not stop the agent
            print(f"[warn] {type(collector).__name__} failed: {e}")
    add_events(events)
    alerts = engine.process(events)
    for a in alerts:
        add_alert(a["severity"], a["rule"], a["host"], a["summary"], ts=a["ts"], mitre=a["mitre"])
    return events, alerts


def main() -> int:
    parser = argparse.ArgumentParser(description="Fluxo endpoint agent")
    parser.add_argument("--watch", default=str(PROJECT_ROOT / "data" / "watched"), help="folder to monitor")
    parser.add_argument("--interval", type=float, default=5.0, help="seconds between checks (minimum 1)")
    parser.add_argument("--auth-logs", action="store_true", help="also watch failed Windows logons (needs administrator)")
    args = parser.parse_args()
    interval = max(1.0, args.interval)

    host = socket.gethostname()
    engine = DetectionEngine(load_rules())
    collectors = [ProcessCollector(host), ListenPortCollector(host), FileWatcher(args.watch, host)]
    if args.auth_logs:
        collectors.append(FailedLogonCollector(host))

    prune_events()
    print(f"Fluxo agent on {host}")
    print(f"  rules loaded : {', '.join(r['id'] for r in engine.rules)}")
    print(f"  watching     : {Path(args.watch).resolve()}")
    print(f"  interval     : {interval:g}s")
    run_cycle(collectors, engine)  # first cycle only records a baseline
    print("Baseline recorded. Watching... (Ctrl+C to stop)")

    try:
        while True:
            time.sleep(interval)
            _events, alerts = run_cycle(collectors, engine)
            for a in alerts:
                print(f"[ALERT {a['severity'].upper()}] {a['rule']}: {a['summary']}")
    except KeyboardInterrupt:
        print("\nAgent stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
