"""Convert Sigma detection rules to Fluxo YAML rules.

Sigma (https://github.com/SigmaHQ/sigma) is the open standard for detection
rules. This converter handles the most common Sigma constructs:

- title, description, level, status
- tags with attack.tXXXX for MITRE ATT&CK mapping
- logsource.category for event-type mapping
- detection.selection with contains / endswith / startswith / |contains modifiers
- condition: selection or condition: 1 of selection

Usage:
    python -m tools.sigma.converter path/to/sigma/rule.yml > output.yml
    python -m tools.sigma.converter --dir path/to/sigma/rules/ > output.yml
"""

import argparse
import glob
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("pyyaml is required: pip install pyyaml", file=sys.stderr)
    sys.exit(1)


# Sigma level -> Fluxo severity
LEVEL_MAP = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}

# Sigma logsource category -> Fluxo event type
CATEGORY_MAP = {
    "process_creation": "process_start",
    "process_start": "process_start",
    "network_connection": "listen_port_new",
    "network_connect": "listen_port_new",
    "authentication": "failed_logon",
    "file_event": "file_modified",
    "file_change": "file_modified",
    "file_create": "file_created",
    "file_delete": "file_deleted",
    "registry_event": "startup_entry_new",
    "driver_load": "process_start",
    "image_load": "process_start",
}

# MITRE tag prefix
MITRE_PREFIX = "attack."


def _sigma_modifier(field_name: str) -> tuple[str, str]:
    """Split a Sigma field name like 'Image|endswith' into (field, modifier)."""
    if "|" in field_name:
        field, mod = field_name.rsplit("|", 1)
        return field, mod
    return field_name, "equals"


def _fluxo_op(modifier: str) -> str:
    """Map a Sigma field modifier to a Fluxo rule operator."""
    return {
        "contains": "contains_any",
        "endswith": "contains_any",
        "startswith": "contains_any",
        "equals": "equals",
        "is": "equals",
        "in": "in",
    }.get(modifier, "equals")


def _normalize_field_name(name: str) -> str:
    """Map common Sigma field names to Fluxo internal event data keys."""
    mapping = {
        "Image": "exe",
        "ParentImage": "parent_exe",
        "CommandLine": "cmdline",
        "User": "user",
        "SourceIp": "src_ip",
        "DestinationIp": "dst_ip",
        "SourcePort": "src_port",
        "DestinationPort": "dst_port",
        "Protocol": "proto",
        "CurrentDirectory": "cwd",
        "ProcessId": "pid",
    }
    return mapping.get(name, name.lower())


def _extract_mitre(tags: list[str]) -> tuple[str | None, str | None]:
    """Extract MITRE technique and tactic from Sigma tags.

    Tags come in two forms:
      * attack.t1059.001  -> MITRE technique T1059.001
      * attack.execution  -> MITRE tactic "execution"
    """
    mitre = None
    tactic = None
    for tag in tags:
        if not tag.startswith(MITRE_PREFIX):
            continue
        value = tag[len(MITRE_PREFIX) :]
        # Technique tags start with 't' followed by digits: attack.t1059.001
        if value.startswith("t") and value[1:].replace(".", "").isdigit():
            mitre = "T" + value[1:].upper()
        else:
            # Tactic tag: attack.execution -> execution
            tactic = value
    return mitre, tactic


_MITRE_TO_TACTIC = {
    "T1059": "execution",
    "T1059.001": "execution",
    "T1001": "credential-access",
    "T1110": "credential-access",
    "T1110.003": "credential-access",
    "T1071": "command-and-control",
    "T1046": "initial-access",
    "T1486": "impact",
    "T1204": "execution",
    "T1547": "persistence",
    "T1091": "initial-access",
    "T1571": "command-and-control",
}


def _tactic_for_mitre(mitre: str | None) -> str | None:
    """Map a MITRE technique ID to its tactic, if known."""
    if not mitre:
        return None
    base = mitre.split(".")[0]
    return _MITRE_TO_TACTIC.get(base)


def _selection_to_where(selection: dict, event_type: str) -> list[dict]:
    """Convert a Sigma selection dict to Fluxo where conditions."""
    conditions = []
    for field, value in selection.items():
        field_name, modifier = _sigma_modifier(field)
        fluxo_field = _normalize_field_name(field_name)
        op = _fluxo_op(modifier)

        if isinstance(value, list):
            values = value
        else:
            values = [value]

        conditions.append(
            {
                "field": fluxo_field,
                "op": op,
                "value": values,
            }
        )
    return conditions


def convert(sigma: dict, rule_id_prefix: str = "SIGMA") -> dict | None:
    """Convert a single Sigma rule dict to a Fluxo rule dict."""
    title = sigma.get("title", "Untitled Sigma rule")
    level = sigma.get("level", "medium")
    severity = LEVEL_MAP.get(level, "medium")
    tags = sigma.get("tags", [])
    mitre, tag_tactic = _extract_mitre(tags)
    # If no tactic tag was given, derive it from the MITRE technique.
    tactic = tag_tactic or _tactic_for_mitre(mitre)

    logsource = sigma.get("logsource", {})
    category = logsource.get("category", "")
    event_type = CATEGORY_MAP.get(category)

    if not event_type:
        print(f"Skipping '{title}': unsupported logsource category '{category}'", file=sys.stderr)
        return None

    detection = sigma.get("detection", {})
    selection = detection.get("selection", {})
    if not selection:
        print(f"Skipping '{title}': no detection.selection found", file=sys.stderr)
        return None

    condition = detection.get("condition", "selection")
    # Only handle simple conditions: "selection" or "1 of selection"
    if condition not in ("selection", "1 of selection"):
        print(f"Skipping '{title}': unsupported condition '{condition}'", file=sys.stderr)
        return None

    # Build a Fluxo rule ID from the title
    rule_id = (
        re.sub(r"[^A-Z0-9]", "", title.upper()) or f"{rule_id_prefix}_{abs(hash(title)) % 10000}"
    )

    where = _selection_to_where(selection, event_type)

    rule = {
        "id": rule_id,
        "title": title,
        "severity": severity,
        "type": "match",
        "event_types": [event_type],
        "where": where,
        "group_by": "host",
        "cooldown_seconds": 300,
        "summary": f"Sigma rule: {title}",
    }

    if mitre:
        rule["mitre"] = mitre
    if tactic:
        rule["tactic"] = tactic

    description = sigma.get("description", "")
    if description:
        rule["description"] = description

    return rule


def convert_file(path: str, rule_id_prefix: str = "SIGMA") -> list[dict]:
    """Convert a Sigma rule file to Fluxo rule dicts."""
    with open(path, encoding="utf-8") as f:
        docs = list(yaml.safe_load_all(f))
    results = []
    for doc in docs:
        if not doc or not isinstance(doc, dict):
            continue
        if doc.get("type") not in (None, "Sigma", "detection"):
            continue
        rule = convert(doc, rule_id_prefix)
        if rule:
            results.append(rule)
    return results


def convert_dir(directory: str, rule_id_prefix: str = "SIGMA") -> list[dict]:
    """Convert all Sigma YAML files in a directory."""
    results = []
    for path in sorted(glob.glob(str(Path(directory) / "*.yml"))) + sorted(
        glob.glob(str(Path(directory) / "*.yaml"))
    ):
        results.extend(convert_file(path, rule_id_prefix))
    return results


def to_fluxo_yaml(rules: list[dict]) -> str:
    """Render Fluxo rule dicts as YAML documents."""
    lines = []
    for i, rule in enumerate(rules):
        if i > 0:
            lines.append("---")
        lines.append(yaml.dump(rule, default_flow_style=False, sort_keys=False, allow_unicode=True))
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Convert Sigma rules to Fluxo YAML rules")
    parser.add_argument("paths", nargs="+", help="Sigma rule file(s) or directory(ies)")
    parser.add_argument("--prefix", default="SIGMA", help="Prefix for generated rule IDs")
    parser.add_argument("--output", "-o", help="Output file (default: stdout)")
    args = parser.parse_args(argv)

    all_rules = []
    for path in args.paths:
        p = Path(path)
        if p.is_dir():
            all_rules.extend(convert_dir(str(p), args.prefix))
        else:
            all_rules.extend(convert_file(str(p), args.prefix))

    output = to_fluxo_yaml(all_rules)
    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
        print(f"Wrote {len(all_rules)} rule(s) to {args.output}")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
