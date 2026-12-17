"""Read-only tool: the journal of response actions Fluxo has taken."""

import json
from datetime import datetime

from core.store.db import get_actions


def recent_actions(limit: int = 10) -> list[dict]:
    out = []
    for row in get_actions(limit=limit):
        out.append(
            {
                "id": row["id"],
                "time": datetime.fromtimestamp(row["ts"]).isoformat(timespec="seconds"),
                "action": row["action"],
                "target": row["target"],
                "status": row["status"],
                "detail": json.loads(row["detail"]),
            }
        )
    return out
