"""Store events, run the rules, enrich and store alerts. Shared by the local agent and the server."""

from core.detection.engine import DetectionEngine
from core.enrich.service import enrich_targets
from core.store.db import add_alert, add_events, add_events_deduped


def detect_and_store(
    events: list[dict], engine: DetectionEngine, enricher=enrich_targets, warn=print
) -> list[dict]:
    """Run the rules over events that are already stored; store and return the alerts."""
    alerts = engine.process(events)
    for a in alerts:
        a["enrichment"] = None
        if a.get("enrich") and enricher is not None:
            try:
                a["enrichment"] = enricher(a["enrich"]) or None
            except Exception as e:  # enrichment is a bonus; never lose the alert
                warn(f"[warn] enrichment failed: {type(e).__name__}")
        add_alert(
            a["severity"],
            a["rule"],
            a["host"],
            a["summary"],
            ts=a["ts"],
            mitre=a["mitre"],
            enrichment=a["enrichment"],
            tactic=a.get("tactic"),
            entities=a.get("entities"),
        )
    return alerts


def store_and_detect(
    events: list[dict], engine: DetectionEngine, enricher=enrich_targets
) -> list[dict]:
    """Local mode: every event is new."""
    add_events(events)
    return detect_and_store(events, engine, enricher)


def ingest(
    events: list[dict], engine: DetectionEngine, agent_id: str | None, enricher=None
) -> tuple[list[dict], list[dict]]:
    """Server mode: ignore duplicates (by event_id); return (new events, alerts raised by them)."""
    fresh = add_events_deduped(events, agent_id)
    return fresh, detect_and_store(fresh, engine, enricher)
