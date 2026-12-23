"""Read-only tool: list recent alerts from the local store."""

import json
from datetime import datetime

from core.store.db import get_alerts

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def recent_alerts(limit: int = 10, min_severity: str = "low") -> list[dict]:
    floor = SEVERITY_RANK[min_severity]
    results = []
    for row in get_alerts(limit=200):
        if SEVERITY_RANK.get(row["severity"], 0) < floor:
            continue
        item = {
            "id": row["id"],
            "time": datetime.fromtimestamp(row["ts"]).isoformat(timespec="seconds"),
            "severity": row["severity"],
            "rule": row["rule"],
            "mitre": row["mitre"],
            "tactic": row["tactic"],
            "host": row["host"],
            "summary": row["summary"],
        }
        if row["enrichment"]:
            item["enrichment"] = json.loads(row["enrichment"])
        results.append(item)
        if len(results) >= limit:
            break
    return results
