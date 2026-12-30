"""Change an incident's workflow status (open / investigating / closed). Local database only."""

from core.detection.incidents import current_incidents
from core.store.db import add_action, set_incident_state

STATUSES = {"open", "investigating", "closed"}


def update_incident(incident_id: int, status: str) -> dict:
    if status not in STATUSES:
        return {"status": "error", "reason": f"status must be one of {sorted(STATUSES)}"}
    inc = next((i for i in current_incidents() if i["key"] == incident_id), None)
    if inc is None:
        return {"status": "error", "reason": "no incident with that id in the last 7 days"}
    previous = inc["status"]
    set_incident_state(incident_id, status)
    action_id = add_action("update_incident", inc["id"], {"from": previous, "to": status})
    return {
        "status": "ok",
        "incident": inc["id"],
        "was": previous,
        "now": status,
        "journal_id": action_id,
    }
