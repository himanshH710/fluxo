"""Playbooks: YAML-defined response playbooks for Fluxo incidents.

A playbook is a YAML file with conditions that match against incidents and
a list of actions to run when they match. Each action goes through the policy
gate (confirmation + PIN for risky tiers) before executing.

Example playbook:

    id: ransomware_response
    name: Ransomware response
    description: Block the attacker IP and quarantine the suspicious program
    conditions:
      - rule: MASS_FILE_CHANGE
        severity: critical
      - title: "Probable ransomware-style intrusion"
    actions:
      - tool: block_ip
        args:
          ip: "{{ alert.ip }}"
          reason: "Ransomware C2 address from {{ incident.id }}"
        confirm: true
      - tool: quarantine_file
        args:
          path: "{{ alert.exe }}"
        confirm: true
        dry_run: true   # don't actually move the file, just report what would happen

Conditions use Jinja2-style templating on alert fields. `{{ alert.ip }}`, `{{ alert.exe }}`,
`{{ alert.host }}`, etc. refer to the triggering alert's data.
Actions support `{{ incident.key }}`, `{{ incident.score }}`, etc. from the incident.

Playbooks are stored in `core/playbooks/*.yml` and loaded with `load_playbooks()`.
"""

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

PLAYBOOKS_DIR = Path(__file__).with_name("playbooks")


@dataclass
class PlaybookAction:
    tool: str
    args: dict
    confirm: bool = True
    dry_run: bool = False


@dataclass
class Playbook:
    id: str
    name: str
    description: str
    conditions: list[dict]
    actions: list[PlaybookAction]
    enabled: bool = True

    def matches(self, alert: dict) -> bool:
        """Return True if this alert matches all conditions."""
        for cond in self.conditions:
            for key, wanted in cond.items():
                actual = alert.get(key, "")
                if isinstance(wanted, str) and "*" in wanted:
                    if not fnmatch.fnmatch(str(actual), wanted):
                        return False
                elif actual != wanted:
                    return False
        return True

    def render_args(self, alert: dict, incident: dict) -> dict:
        """Render Jinja2-style templates in action args using alert + incident data."""
        ctx = {**alert, **incident, "alert": alert, "incident": incident}
        result = {}
        for k, v in self.args.items():
            if isinstance(v, str):
                result[k] = _render(v, ctx)
            else:
                result[k] = v
        return result


def _render(template: str, ctx: dict) -> str:
    """Simple {{ var }} renderer."""

    def repl(m):
        key = m.group(1).strip()
        parts = key.split(".")
        val = ctx
        for p in parts:
            if isinstance(val, dict) and p in val:
                val = val[p]
            else:
                return m.group(0)  # leave unresolved
        return str(val)

    return re.compile(r"\{\{\s*([^}]+)\s*\}\}").sub(repl, template)


def load_playbooks(directory: Path = PLAYBOOKS_DIR) -> list[Playbook]:
    """Load all playbook YAML files from the directory."""
    playbooks = []
    if not directory.exists():
        return playbooks
    for path in sorted(directory.glob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            continue
        actions = [
            PlaybookAction(
                tool=a["tool"],
                args=a.get("args", {}),
                confirm=a.get("confirm", True),
                dry_run=a.get("dry_run", False),
            )
            for a in raw.get("actions", [])
        ]
        playbooks.append(
            Playbook(
                id=raw["id"],
                name=raw.get("name", raw["id"]),
                description=raw.get("description", ""),
                conditions=raw.get("conditions", []),
                actions=actions,
                enabled=raw.get("enabled", True),
            )
        )
    return playbooks


def find_matching_playbooks(
    alerts: list[dict], incidents: list[dict]
) -> list[tuple[Playbook, dict, dict]]:
    """Find (playbook, alert, incident) triples where the playbook matches an alert
    inside an incident."""
    results = []
    playbooks = load_playbooks()
    for pb in playbooks:
        if not pb.enabled:
            continue
        for inc in incidents:
            for alert in inc["alerts"]:
                if pb.matches(alert):
                    results.append((pb, alert, inc))
    return results


def run_playbook(
    pb: Playbook, alert: dict, incident: dict, gate, confirm_fn, ask_pin_fn, registry
) -> list[dict]:
    """Run all actions in a playbook through the policy gate. Returns results."""
    results = []
    for action in pb.actions:
        rendered = action.render_args(alert, incident)
        if action.dry_run:
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "dry_run",
                    "reason": "dry run: would execute but skipped",
                }
            )
            continue
        decision = gate.evaluate(action.tool, rendered)
        if not decision.allowed:
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "denied",
                    "reason": decision.reason,
                }
            )
            continue
        if action.confirm and not confirm_fn(gate._confirmation_text(action.tool, rendered)):
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "declined",
                    "reason": "user declined",
                }
            )
            continue
        if decision.needs_pin:
            pin_error = gate._pin_step(ask_pin_fn)
            if pin_error:
                results.append(
                    {
                        "tool": action.tool,
                        "args": rendered,
                        "status": "denied",
                        "reason": pin_error,
                    }
                )
                continue
        fn = registry.get(action.tool)
        if fn is None:
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "error",
                    "reason": "tool not implemented",
                }
            )
            continue
        try:
            result = fn(**rendered)
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "ok",
                    "result": result,
                }
            )
        except Exception as e:  # noqa: BLE001
            results.append(
                {
                    "tool": action.tool,
                    "args": rendered,
                    "status": "error",
                    "reason": str(e),
                }
            )
    return results


def rollback(action_result: dict) -> dict:
    """Attempt to roll back a completed action if it supports undo."""
    tool = action_result["tool"]
    args = action_result.get("args", {})
    if tool == "quarantine_file":
        from tools.response.quarantine import restore_file

        path = args.get("path")
        if path:
            try:
                restore_file(path)
                return {"status": "ok", "reason": "quarantine rolled back: file restored"}
            except Exception as e:  # noqa: BLE001
                return {"status": "error", "reason": f"rollback failed: {e}"}
    elif tool == "block_ip":
        from tools.response.firewall import unblock_ip

        ip = args.get("ip")
        if ip:
            try:
                unblock_ip(ip)
                return {"status": "ok", "reason": "firewall block rolled back: IP unblocked"}
            except Exception as e:  # noqa: BLE001
                return {"status": "error", "reason": f"rollback failed: {e}"}
    elif tool == "kill_process":
        return {"status": "error", "reason": "kill_process cannot be rolled back"}
    return {"status": "error", "reason": f"no rollback for {tool}"}
