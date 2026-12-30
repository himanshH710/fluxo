"""Rule-based detection. No AI here: rules are deterministic and testable.

Two rule types (see core/detection/rules/*.yml):
  match      one event satisfies the conditions
  threshold  at least N matching events inside a time window, grouped by a field
"""

from collections import defaultdict, deque
from pathlib import Path

import yaml

RULES_DIR = Path(__file__).with_name("rules")
SEVERITIES = {"low", "medium", "high", "critical"}
OPS = {"equals", "contains_any", "in", "not_in", "not_contains_any"}
ENRICH_KINDS = {"ip", "file_hash"}
TACTICS = {
    "initial-access",
    "execution",
    "persistence",
    "credential-access",
    "command-and-control",
    "exfiltration",
    "impact",
}

# Which event fields identify "things" an alert is about. Alerts that share one of these
# are linked into the same incident (see incidents.py).
ENTITY_FIELDS = {
    "process_start": [("process", "name")],
    "listen_port_new": [("process", "process"), ("port", "port")],
    "failed_logon": [("user", "user"), ("ip", "ip")],
    "startup_entry_new": [("process", "target")],
    "file_created": [("folder", "root")],
    "file_modified": [("folder", "root")],
    "file_deleted": [("folder", "root")],
    "usb_device_new": [("device", "mountpoint")],
    "suricata_alert": [("ip", "src_ip")],
}
NO_VALUE = {"", "-", "::1", "127.0.0.1", "0.0.0.0", "::", "?"}  # nosec B104 - placeholder meaning "no value", not a bind address


def _entity_value(kind: str, value) -> str | None:
    text = "".join(ch for ch in str(value) if ch.isprintable()).strip()
    if text.lower() in NO_VALUE:
        return None
    if kind == "process":
        text = text.replace("\\", "/").split("/")[-1]  # keep only the program name
    return text.lower()[:120] or None


def extract_entities(event: dict) -> list[list[str]]:
    found = []
    for kind, field_name in ENTITY_FIELDS.get(event["type"], []):
        value = _entity_value(kind, event["data"].get(field_name, ""))
        if value and [kind, value] not in found:
            found.append([kind, value])
    return found


class RuleError(ValueError):
    pass


def _norm(value):
    """Case-insensitive, and Windows/Unix path separators compare equal."""
    if isinstance(value, str):
        return value.lower().replace("\\", "/")
    return value


def _clean(value, limit: int = 120) -> str:
    """Make a value safe to put in an alert: no control characters, bounded length."""
    text = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    return text[:limit]


class _Context(dict):
    def __missing__(self, key):
        return "?"


def _validate(raw: dict, filename: str) -> dict:
    def fail(message):
        raise RuleError(f"{filename}: {message}")

    for key in ("id", "title", "severity", "type", "event_types", "summary"):
        if key not in raw:
            fail(f"missing '{key}'")
    if raw["severity"] not in SEVERITIES:
        fail(f"severity must be one of {sorted(SEVERITIES)}")
    if raw["type"] not in ("match", "threshold"):
        fail("type must be 'match' or 'threshold'")
    if "tactic" in raw and raw["tactic"] not in TACTICS:
        fail(f"tactic must be one of {sorted(TACTICS)}")
    if not isinstance(raw["event_types"], list) or not raw["event_types"]:
        fail("event_types must be a non-empty list")
    rule = {
        "mitre": None,
        "tactic": None,
        "group_by": "host",
        "cooldown_seconds": 300,
        "where": [],
        "enrich": [],
        **raw,
    }
    for spec in rule["enrich"]:
        if (
            not isinstance(spec, dict)
            or spec.get("kind") not in ENRICH_KINDS
            or "field" not in spec
        ):
            fail(f"bad enrich entry {spec!r}; each needs kind ({sorted(ENRICH_KINDS)}) and field")
    for cond in rule["where"]:
        if not {"field", "op", "value"} <= set(cond) or cond["op"] not in OPS:
            fail(f"bad condition {cond!r}; each needs field, op ({sorted(OPS)}), value")
    if rule["type"] == "threshold":
        for key in ("threshold", "window_seconds"):
            if not isinstance(rule.get(key), int) or rule[key] < 1:
                fail(f"threshold rules need a positive integer '{key}'")
    return rule


def load_rules(directory: str | Path = RULES_DIR) -> list[dict]:
    rules = []
    for path in sorted(Path(directory).glob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:  # empty placeholder file
            continue
        rules.append(_validate(raw, path.name))
    return rules


def _matches(cond: dict, data: dict) -> bool:
    actual = _norm(data.get(cond["field"]))
    wanted = cond["value"]
    if cond["op"] == "equals":
        return actual == _norm(wanted)
    values = [_norm(v) for v in wanted]
    if cond["op"] == "in":
        return actual in values
    if cond["op"] == "not_in":
        return actual not in values
    found = isinstance(actual, str) and any(v in actual for v in values)
    return found if cond["op"] == "contains_any" else not found  # contains_any / not_contains_any


class DetectionEngine:
    def __init__(self, rules: list[dict]):
        self.rules = rules
        self._windows: dict = defaultdict(deque)
        self._last_alert: dict = {}

    def process(self, events: list[dict]) -> list[dict]:
        alerts = []
        for event in sorted(events, key=lambda e: e["ts"]):
            for rule in self.rules:
                if event["type"] not in rule["event_types"]:
                    continue
                if not all(_matches(c, event["data"]) for c in rule["where"]):
                    continue
                alert = self._apply(rule, event)
                if alert:
                    alerts.append(alert)
        return alerts

    def _apply(self, rule: dict, event: dict) -> dict | None:
        group = rule["group_by"]
        raw_key = event["host"] if group == "host" else event["data"].get(group)
        key = _clean(raw_key) if raw_key is not None else "?"
        slot = (rule["id"], key)

        count = 1
        if rule["type"] == "threshold":
            window = self._windows[slot]
            window.append(event["ts"])
            while window and event["ts"] - window[0] > rule["window_seconds"]:
                window.popleft()
            count = len(window)
            if count < rule["threshold"]:
                return None

        last = self._last_alert.get(slot)
        if last is not None and event["ts"] - last < rule["cooldown_seconds"]:
            return None
        self._last_alert[slot] = event["ts"]

        context = _Context({k: _clean(v) for k, v in event["data"].items()})
        context.update(
            host=_clean(event["host"]),
            count=count,
            key=key,
            window_seconds=rule.get("window_seconds", "?"),
        )
        targets = []
        for spec in rule["enrich"]:
            value = event["data"].get(spec["field"])
            if value:
                targets.append({"kind": spec["kind"], "value": str(value)})
        return {
            "ts": event["ts"],
            "severity": rule["severity"],
            "rule": rule["id"],
            "mitre": rule["mitre"],
            "tactic": rule["tactic"],
            "entities": extract_entities(event),
            "host": event["host"],
            "summary": rule["summary"].format_map(context)[:300],
            "enrich": targets,
        }
