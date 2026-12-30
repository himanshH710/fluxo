"""Read Suricata EVE JSON alerts and forward them to a Fluxo server.

Usage:
    python tools/suricata_forwarder.py \
        --eve /var/log/suricata/eve.json \
        --server http://fluxo:8000 \
        --token <agent-token> \
        --host linux-sensor
"""

import argparse
import time

from agent.collectors.suricata import SuricataCollector
from agent.transport import Transport


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Forward Suricata EVE alerts to Fluxo server")
    parser.add_argument("--eve", required=True, help="Path to Suricata EVE JSON log")
    parser.add_argument("--server", required=True, help="Fluxo server URL, e.g. http://fluxo:8000")
    parser.add_argument("--token", required=True, help="Fluxo agent ingest token")
    parser.add_argument("--host", default="linux-sensor", help="Host name for events")
    parser.add_argument("--interval", type=float, default=2.0, help="Poll interval in seconds")
    args = parser.parse_args(argv)

    collector = SuricataCollector(args.host, args.eve)
    transport = Transport(
        args.server, args.token, "/tmp/suricata_spool.jsonl", allow_insecure=True, warn=print
    )  # nosec B108 - intentional temp spool file for the forwarder

    print(f"Suricata forwarder: {args.eve} -> {args.server} (host={args.host})")
    try:
        while True:
            events = collector.poll()
            if events:
                transport.enqueue(events)
                result = transport.flush()
                print(
                    f"[{time.strftime('%H:%M:%S')}] forwarded {len(events)} alert(s), "
                    f"status={result['status']}"
                )
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nForwarder stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
