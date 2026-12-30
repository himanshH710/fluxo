"""Measure how fast the server ingests events (in-process, so no network or TLS cost is included).

    python scripts/benchmark_ingest.py --events 20000 --batch 500

Uses whichever database is configured (SQLite by default, PostgreSQL with FLUXO_DB_URL), in a
temporary database that is thrown away afterwards. The numbers depend on your machine.
"""

import argparse
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def run(events: int, batch: int) -> dict:
    from fastapi.testclient import TestClient

    from core.schema import to_normalized
    from core.store import db
    from server import auth
    from server.app import ServerConfig, create_app

    tmp = Path(tempfile.mkdtemp())
    if not os.getenv("FLUXO_DB_URL"):
        os.environ["FLUXO_DB"] = str(tmp / "bench.db")
    db.dispose_engines()
    client = TestClient(
        create_app(
            ServerConfig(
                audit_path=tmp / "audit.jsonl",
                requests_per_minute=10**9,
                max_events=max(batch, 500),
            )
        )
    )
    _, token = auth.register_agent("bench", "BENCH-PC", ("ingest", "read"))
    headers = {"Authorization": f"Bearer {token}"}

    now = time.time()
    payload = [
        to_normalized(
            {
                "ts": now - events * 0.01 + i * 0.01,
                "type": "file_modified",
                "host": "BENCH-PC",
                "data": {
                    "root": "D:/data",
                    "path": f"folder{i % 500}/file_{i}.txt",
                    "sha256": None,
                },
            }
        )
        for i in range(events)
    ]
    latencies, alerts, accepted = [], 0, 0
    start = time.perf_counter()
    for i in range(0, events, batch):
        t0 = time.perf_counter()
        response = client.post(
            "/v1/events", json={"events": payload[i : i + batch]}, headers=headers
        )
        latencies.append(time.perf_counter() - t0)
        body = response.json()
        accepted += body["accepted"]
        alerts += body["alerts_created"]
    elapsed = time.perf_counter() - start
    latencies.sort()
    return {
        "database": db.backend_name(),
        "events": events,
        "batch": batch,
        "accepted": accepted,
        "alerts_created": alerts,
        "seconds": elapsed,
        "events_per_second": events / elapsed,
        "batch_p50_ms": statistics.median(latencies) * 1000,
        "batch_p95_ms": latencies[int(len(latencies) * 0.95) - 1] * 1000,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=20000)
    parser.add_argument("--batch", type=int, default=500)
    args = parser.parse_args(argv)
    r = run(args.events, args.batch)
    print(f"database: {r['database']}   events: {r['events']:,}   batch size: {r['batch']}")
    print(f"accepted {r['accepted']:,}, alerts raised {r['alerts_created']}")
    print(f"throughput: {r['events_per_second']:,.0f} events/second  ({r['seconds']:.1f} s total)")
    print(
        f"per batch: median {r['batch_p50_ms']:.0f} ms, 95th percentile {r['batch_p95_ms']:.0f} ms"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
