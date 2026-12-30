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
from agent.collectors.linux_auth import LinuxAuthLogCollector
from agent.collectors.network import ListenPortCollector
from agent.collectors.processes import ProcessCollector
from agent.collectors.startup import StartupEntryCollector
from agent.collectors.suricata import SuricataCollector
from agent.collectors.traffic import OutboundVolumeCollector
from agent.collectors.usb import UsbCollector
from agent.fim import FileWatcher
from agent.transport import Transport
from brain.envfile import load_env, placeholder_keys
from core.detection.engine import DetectionEngine, load_rules
from core.detection.incidents import current_incidents
from core.enrich.service import enrich_targets, summarize
from core.pipeline import store_and_detect
from core.store.db import PROJECT_ROOT, prune_events
from notifications.webhooks import notify_incidents


def run_cycle(
    collectors: list, engine: DetectionEngine, enricher=enrich_targets
) -> tuple[list, list]:
    """Poll every collector once, store events, run rules, enrich and store alerts."""
    events = []
    for collector in collectors:
        try:
            events.extend(collector.poll())
        except Exception as e:  # one broken collector must not stop the agent
            print(f"[warn] {type(collector).__name__} failed: {e}")
    alerts = store_and_detect(events, engine, enricher)
    return events, alerts


def announce_incidents(seen: dict, notify=None) -> list[str]:
    """Lines for incidents that are new or changed since the last call (mutates `seen`).

    If `notify` is provided (a callable taking a list of incident dicts), new
    incidents are also sent through it (Telegram, Slack, etc.).
    """
    lines = []
    new_incidents = []
    for inc in current_incidents(days=1):
        signature = (inc["priority"], len(inc["alert_ids"]))
        if inc["status"] == "closed" or seen.get(inc["key"]) == signature:
            continue
        seen[inc["key"]] = signature
        lines.append(
            f"[INCIDENT {inc['priority']}] {inc['id']} score {inc['score']}: {inc['title']} ({len(inc['alert_ids'])} alerts)"
        )
        new_incidents.append(inc)
    if notify and new_incidents:
        try:
            notify(new_incidents)
        except Exception as e:  # noqa: BLE001 - notifications must not break the agent
            print(f"[warn] notification failed: {e}")
    return lines


def build_collectors(
    host: str, watch: str, auth_logs: bool = False, suricata: bool = False
) -> list:
    collectors = [
        ProcessCollector(host),
        ListenPortCollector(host),
        FileWatcher(watch, host),
        UsbCollector(host),
        OutboundVolumeCollector(host),
    ]
    if sys.platform == "win32":
        collectors.append(StartupEntryCollector(host))
        if auth_logs:
            collectors.append(FailedLogonCollector(host))
    else:
        # Linux (including WSL2): use the auth-log collector for failed SSH logons.
        collectors.append(LinuxAuthLogCollector(host))
    if suricata:
        collectors.append(SuricataCollector(host))
    return collectors


def run_cycle_remote(collectors: list, transport: Transport) -> tuple[list, dict]:
    """Poll every collector once and hand the events to the transport (no local detection)."""
    events = []
    for collector in collectors:
        try:
            events.extend(collector.poll())
        except Exception as e:  # one broken collector must not stop the agent
            print(f"[warn] {type(collector).__name__} failed: {e}")
    transport.enqueue(events)
    return events, transport.flush()


def _read_token(path: str | None) -> str:
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return os.getenv("FLUXO_AGENT_TOKEN", "").strip()


def main_remote(args, host: str, collectors: list) -> int:
    try:
        transport = Transport(
            args.server,
            _read_token(args.token_file),
            PROJECT_ROOT / "data" / "spool.jsonl",
            allow_insecure=args.allow_insecure_http,
        )
    except (ValueError, OSError) as e:
        print(f"Cannot start in server mode: {e}")
        return 2
    print(f"Fluxo agent on {host} (server mode)")
    print(f"  sending to   : {args.server}")
    print(f"  watching     : {Path(args.watch).resolve()}")
    print(
        f"  interval     : {max(1.0, args.interval):g}s   (events waiting from earlier: {transport.pending()})"
    )
    run_cycle_remote(collectors, transport)  # first cycle only records a baseline
    print("Baseline recorded. Sending events... (Ctrl+C to stop)")
    last_status = "ok"
    try:
        while True:
            time.sleep(max(1.0, args.interval))
            events, result = run_cycle_remote(collectors, transport)
            if result["sent"] or result["status"] != last_status:
                print(
                    f"[{result['status']}] sent {result['sent']}, rejected {result['rejected']}, waiting {result['pending']}"
                )
            last_status = result["status"]
    except KeyboardInterrupt:
        print("\nAgent stopped. Unsent events stay in data\\spool.jsonl and go out next time.")
    return 0


def main() -> int:
    load_env()
    for name in placeholder_keys():
        print(
            f"[warn] {name} in .env still contains placeholder text. Replace it with your real key."
        )
    parser = argparse.ArgumentParser(description="Fluxo endpoint agent")
    parser.add_argument(
        "--watch", default=str(PROJECT_ROOT / "data" / "watched"), help="folder to monitor"
    )
    parser.add_argument(
        "--interval", type=float, default=5.0, help="seconds between checks (minimum 1)"
    )
    parser.add_argument(
        "--auth-logs",
        action="store_true",
        help="also watch failed Windows logons (needs administrator)",
    )
    parser.add_argument(
        "--server",
        help="send events to a Fluxo server instead of detecting locally, e.g. http://127.0.0.1:8000",
    )
    parser.add_argument(
        "--token-file", help="file holding the agent token (or set FLUXO_AGENT_TOKEN)"
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="allow plain HTTP to another machine (lab only)",
    )
    parser.add_argument(
        "--suricata", action="store_true", help="also tail Suricata EVE JSON alerts (Linux only)"
    )
    args = parser.parse_args()
    interval = max(1.0, args.interval)

    host = socket.gethostname()
    collectors = build_collectors(host, args.watch, args.auth_logs, args.suricata)
    if args.server:
        return main_remote(args, host, collectors)

    engine = DetectionEngine(load_rules())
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
    if args.suricata:
        print("  suricata     : on (tailing EVE JSON alerts)")

    # Notification setup (Telegram / Slack webhooks)
    notify_fn = None
    tg_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    slack_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    if tg_token and tg_chat:
        print("  notify       : telegram enabled")
        notify_fn = notify_incidents
    elif slack_url:
        print("  notify       : slack enabled")
        notify_fn = notify_incidents
    if notify_fn is None:
        print("  notify       : off (set TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID or SLACK_WEBHOOK_URL)")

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
                for line in announce_incidents(announced, notify=notify_fn):
                    print(line)
    except KeyboardInterrupt:
        print("\nAgent stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
