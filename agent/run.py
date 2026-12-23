"""Fluxo endpoint agent: collect events, run detection rules, enrich and store alerts.

Run from the project root:  python -m agent.run
"""

import argparse
import os
import socket
import sys
import time
from pathlib import Path

from agent.collectors.auth_logs import FailedLogonCollector
from agent.collectors.network import ListenPortCollector
from agent.collectors.processes import ProcessCollector
from agent.collectors.startup import StartupEntryCollector
from agent.collectors.traffic import OutboundVolumeCollector
from agent.collectors.usb import UsbCollector
from agent.fim import FileWatcher
from brain.envfile import load_env, placeholder_keys
from core.detection.engine import DetectionEngine, load_rules
from core.detection.incidents import current_incidents
from core.enrich.service import enrich_targets, summarize
from core.store.db import PROJECT_ROOT, add_alert, add_events, prune_events


def run_cycle(collectors: list, engine: DetectionEngine, enricher=enrich_targets) -> tuple[list, list]:
    """Poll every collector once, store events, run rules, enrich and store alerts."""
    events = []
    for collector in collectors:
        try:
            events.extend(collector.poll())
        except Exception as e:  # one broken collector must not stop the agent
            print(f"[warn] {type(collector).__name__} failed: {e}")
    add_events(events)
    alerts = engine.process(events)
    for a in alerts:
        a["enrichment"] = None
        if a.get("enrich") and enricher is not None:
            try:
                a["enrichment"] = enricher(a["enrich"]) or None
            except Exception as e:  # enrichment is a bonus; never lose the alert
                print(f"[warn] enrichment failed: {type(e).__name__}")
        add_alert(
            a["severity"], a["rule"], a["host"], a["summary"],
            ts=a["ts"], mitre=a["mitre"], enrichment=a["enrichment"],
            tactic=a.get("tactic"), entities=a.get("entities"),
        )
    return events, alerts


def announce_incidents(seen: dict) -> list[str]:
    """Lines for incidents that are new or changed since the last call (mutates `seen`)."""
    lines = []
    for inc in current_incidents(days=1):
        signature = (inc["priority"], len(inc["alert_ids"]))
        if inc["status"] == "closed" or seen.get(inc["key"]) == signature:
            continue
        seen[inc["key"]] = signature
        lines.append(f"[INCIDENT {inc['priority']}] {inc['id']} score {inc['score']}: {inc['title']} ({len(inc['alert_ids'])} alerts)")
    return lines


def main() -> int:
    load_env()
    for name in placeholder_keys():
        print(f"[warn] {name} in .env still contains placeholder text. Replace it with your real key.")
    parser = argparse.ArgumentParser(description="Fluxo endpoint agent")
    parser.add_argument("--watch", default=str(PROJECT_ROOT / "data" / "watched"), help="folder to monitor")
    parser.add_argument("--interval", type=float, default=5.0, help="seconds between checks (minimum 1)")
    parser.add_argument("--auth-logs", action="store_true", help="also watch failed Windows logons (needs administrator)")
    args = parser.parse_args()
    interval = max(1.0, args.interval)

    host = socket.gethostname()
    engine = DetectionEngine(load_rules())
    collectors = [
        ProcessCollector(host), ListenPortCollector(host), FileWatcher(args.watch, host),
        UsbCollector(host), OutboundVolumeCollector(host),
    ]
    if sys.platform == "win32":
        collectors.append(StartupEntryCollector(host))
    if args.auth_logs:
        collectors.append(FailedLogonCollector(host))

    auto_enrich = os.getenv("ENRICH_AUTO", "1") != "0"
    enricher = enrich_targets if auto_enrich else None

    prune_events()
    print(f"Fluxo agent on {host}")
    print(f"  rules loaded : {', '.join(r['id'] for r in engine.rules)}")
    print(f"  watching     : {Path(args.watch).resolve()}")
    print(f"  interval     : {interval:g}s")
    if not auto_enrich:
        print("  enrichment   : off (ENRICH_AUTO=0)")
    else:
        missing = [k for k in ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY") if not os.getenv(k)]
        print("  enrichment   : on" + (f" (no key for: {', '.join(missing)})" if missing else ""))
    announced: dict = {}
    run_cycle(collectors, engine, enricher)  # first cycle only records a baseline
    print("Baseline recorded. Watching... (Ctrl+C to stop)")

    try:
        while True:
            time.sleep(interval)
            _events, alerts = run_cycle(collectors, engine, enricher)
            for a in alerts:
                print(f"[ALERT {a['severity'].upper()}] {a['rule']}: {a['summary']}")
                for result in a.get("enrichment") or []:
                    print(f"   -> {summarize(result)}")
            if alerts:
                for line in announce_incidents(announced):
                    print(line)
    except KeyboardInterrupt:
        print("\nAgent stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
