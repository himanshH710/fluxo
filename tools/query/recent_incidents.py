"""Read-only tools: the ranked incident queue and one incident's full timeline."""

from core.detection.incidents import (
    current_incidents,
    incident_detail,
    summarize_incident,
)


def recent_incidents(limit: int = 5, min_priority: str = "P4", status: str = "") -> list[dict]:
    floor = int(min_priority[1])
    wanted = [status] if status else ["open", "investigating"]
    found = [
        i for i in current_incidents() if int(i["priority"][1]) <= floor and i["status"] in wanted
    ]
    return [summarize_incident(i) for i in found[:limit]]


def get_incident(incident_id: int) -> dict:
    for inc in current_incidents():
        if inc["key"] == incident_id:
            return incident_detail(inc)
    return {"status": "error", "reason": "no incident with that id in the last 7 days"}
