"""Group alerts into incidents, score them, and rank them.

Two kinds of links join alerts:
  * strong: they share an entity (same program, remote IP or account) within 24 hours
  * weak:   they happened on the same host within a few minutes of each other
Only strong links earn the "attack chain" bonus, so two unrelated programs that merely
ran close together do not look like an intrusion. The score is a transparent sum
(see score_breakdown) rather than a model output, so every priority can be explained.

Cross-host correlation: when the same entity (program, IP, account) appears on multiple
hosts, that's a stronger signal than same-host activity alone. Alerts from different
monitoring sources (Windows agent, Linux agent, Suricata IDS) corroborate each other,
so multi-source incidents score higher.
"""

import json
import os
import time
from datetime import datetime

from core.store.db import alerts_since, get_incident_states

SEVERITY_POINTS = {"low": 10, "medium": 30, "high": 55, "critical": 80}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
TACTIC_ORDER = [
    "initial-access",
    "execution",
    "persistence",
    "credential-access",
    "command-and-control",
    "exfiltration",
    "impact",
]
TACTIC_LABEL = {
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "credential-access": "Credential Access",
    "command-and-control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}
LINK_KINDS = {"process", "ip", "user"}
# Common programs that say nothing about two alerts being related.
GENERIC_PROCESSES = {
    "python.exe",
    "pythonw.exe",
    "svchost.exe",
    "cmd.exe",
    "powershell.exe",
    "explorer.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "code.exe",
    "node.exe",
    "system",
    "services.exe",
}
HOST_GAP_SECONDS = int(os.getenv("FLUXO_INCIDENT_GAP_SECONDS", "120"))
ENTITY_WINDOW_SECONDS = 24 * 3600
PRIORITIES = [(80, "P1"), (55, "P2"), (30, "P3"), (0, "P4")]

# Cross-host scoring bonuses.
# An incident touching multiple monitoring sources is more likely to be a real
# coordinated attack than one source acting alone.
CROSS_SOURCE_BONUS = {2: 5, 3: 10}  # 2 sources: +5, 3+ sources: +10
# When an entity is shared across hosts, that's lateral movement: +5.
CROSS_HOST_ENTITY_BONUS = 5

NEXT_STEPS = {
    "Probable ransomware-style intrusion": [
        "Disconnect the machine from the network to stop spread.",
        "Identify the first program in the timeline (the likely entry point) and quarantine it.",
        "Do not reboot; check which folders were changed and whether backups are intact.",
        "Reset passwords used on this machine from a clean device.",
    ],
    "Mass file modification (possible ransomware)": [
        "Check immediately whether the files are encrypted or renamed.",
        "Find which program is writing the files (Task Manager or list_processes) and stop it if it is not yours.",
        "Disconnect from the network if encryption is confirmed.",
    ],
    "Possible data exfiltration": [
        "Identify which program is uploading (check running processes and recent downloads).",
        "Review recent file access and removable drives for the data that may have left.",
        "Block the destination address if it is known to be malicious.",
    ],
    "Credential attack": [
        "Check whether any attempt succeeded (look for a successful logon after the failures).",
        "Block the source address if it is public, and enforce account lockout or MFA.",
        "Rotate the targeted account's password.",
    ],
    "Suspicious program opening a network backdoor": [
        "Check the program's reputation (check_hash) and where it came from.",
        "Stop the program and quarantine the file if it is not legitimate.",
        "Review the firewall and listening ports afterwards.",
    ],
    "Malware establishing persistence": [
        "Remove the startup entry and quarantine the program it launches.",
        "Check for other persistence (scheduled tasks, services) that this tool does not yet monitor.",
    ],
    "New startup entry": [
        "Confirm that you installed this program; if not, remove the entry and scan the file."
    ],
    "New network listener": [
        "Confirm the program is expected; if not, stop it and block inbound access to the port."
    ],
    "Suspicious program execution": [
        "Check the file's reputation (check_hash) and its origin (Downloads, email, USB).",
        "Quarantine it if you do not recognise it.",
    ],
    "Removable media activity": [
        "Confirm you connected the drive; scan it before opening files from it."
    ],
    "Suspicious activity": ["Review the timeline and decide whether the activity is expected."],
}


class _UnionFind:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, x):
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def priority_for(score: int) -> str:
    return next(label for floor, label in PRIORITIES if score >= floor)


def classify(tactics: set[str]) -> str:
    t = tactics
    if "impact" in t and t & {
        "execution",
        "persistence",
        "command-and-control",
        "initial-access",
        "exfiltration",
    }:
        return "Probable ransomware-style intrusion"
    if "impact" in t:
        return "Mass file modification (possible ransomware)"
    if "exfiltration" in t:
        return "Possible data exfiltration"
    if "credential-access" in t:
        return "Credential attack"
    if {"execution", "command-and-control"} <= t:
        return "Suspicious program opening a network backdoor"
    if {"execution", "persistence"} <= t:
        return "Malware establishing persistence"
    if "persistence" in t:
        return "New startup entry"
    if "command-and-control" in t:
        return "New network listener"
    if "execution" in t:
        return "Suspicious program execution"
    if "initial-access" in t:
        return "Removable media activity"
    return "Suspicious activity"


def _reputation(alerts: list[dict]) -> tuple[bool, bool, bool]:
    """(bad reputation, very bad reputation, every file looked up is known clean)."""
    bad = very_bad = False
    files = clean = 0
    for a in alerts:
        for r in a.get("enrichment") or []:
            if r.get("status") != "ok":
                continue
            if r.get("kind") == "ip":
                bad |= r.get("abuse_score", 0) >= 50
                very_bad |= r.get("abuse_score", 0) >= 90
            if r.get("kind") == "file_hash":
                files += 1
                bad |= r.get("malicious", 0) >= 5
                very_bad |= r.get("malicious", 0) >= 20
                clean += r.get("malicious", 1) == 0 and r.get("engines_total", 0) >= 50
    return bad, very_bad, bool(files) and clean == files


def _chain_progression(chain: list[dict]) -> list[str]:
    """Tactics of an entity-linked chain in order of first appearance, if they follow attack order."""
    seen: list[str] = []
    for a in sorted(chain, key=lambda a: a["ts"]):
        t = a.get("tactic")
        if t in TACTIC_ORDER and t not in seen:
            seen.append(t)
    indexes = [TACTIC_ORDER.index(t) for t in seen]
    return seen if len(seen) >= 2 and indexes == sorted(indexes) else []


def score_breakdown(alerts: list[dict], chains: list[list[dict]]) -> tuple[int, list[str]]:
    worst = max(alerts, key=lambda a: SEVERITY_ORDER[a["severity"]])["severity"]
    bad, very_bad, all_clean = _reputation(alerts)
    base = SEVERITY_POINTS[worst]
    if very_bad and base < SEVERITY_POINTS["high"]:
        parts = [
            (
                SEVERITY_POINTS["high"],
                f"highest severity is {worst}, raised to high because a lookup shows a very bad reputation",
            )
        ]
    else:
        parts = [(base, f"highest severity is {worst}")]
    tactics = {a["tactic"] for a in alerts if a.get("tactic")}
    if len(tactics) > 1:
        parts.append((3 * (len(tactics) - 1), f"{len(tactics)} different attack stages seen"))
    best = max((_chain_progression(c) for c in chains), key=len, default=[])
    if best:
        names = " -> ".join(TACTIC_LABEL[t] for t in best)
        parts.append((12 + (6 if len(best) >= 3 else 0), f"linked chain in attack order: {names}"))
    if len(alerts) > 1:
        parts.append((min(10, 2 * (len(alerts) - 1)), f"{len(alerts)} alerts"))
    if bad:
        parts.append((10, "bad reputation on a lookup (VirusTotal or AbuseIPDB)"))
    elif all_clean and len(tactics) <= 1:
        parts.append((-10, "every file looked up is known clean"))

    # Cross-host correlation bonuses.
    sources = {a.get("source", "agent") for a in alerts}
    if len(sources) >= 3:
        parts.append(
            (
                CROSS_SOURCE_BONUS[3],
                f"{len(sources)} monitoring sources corroborate ({', '.join(sorted(sources))})",
            )
        )
    elif len(sources) == 2:
        parts.append(
            (
                CROSS_SOURCE_BONUS[2],
                f"{len(sources)} monitoring sources corroborate ({', '.join(sorted(sources))})",
            )
        )

    hosts = {a["host"] for a in alerts}
    if len(hosts) > 1:
        # Cross-host entity sharing: same program/IP/account on multiple hosts = lateral movement.
        cross_host_entities = 0
        entity_hosts: dict = {}
        for a in alerts:
            for kind, value in a.get("entities") or []:
                if kind in LINK_KINDS and (kind != "process" or value not in GENERIC_PROCESSES):
                    entity_hosts.setdefault((kind, value), set()).add(a["host"])
        for hosts_for_entity in entity_hosts.values():
            if len(hosts_for_entity) > 1:
                cross_host_entities += 1
        if cross_host_entities:
            parts.append(
                (
                    cross_host_entities * CROSS_HOST_ENTITY_BONUS,
                    f"{cross_host_entities} entity shared across hosts (lateral movement)",
                )
            )

    score = max(0, min(100, sum(p for p, _ in parts)))
    return score, [f"{p:+d}: {why}" for p, why in parts]


def build_incidents(
    alerts: list[dict], states: dict | None = None, host_gap: int | None = None
) -> list[dict]:
    """alerts: dicts with id, ts, severity, rule, mitre, tactic, host, summary, entities, enrichment."""
    host_gap = HOST_GAP_SECONDS if host_gap is None else host_gap
    states = states or {}
    alerts = sorted(alerts, key=lambda a: (a["ts"], a["id"]))
    n = len(alerts)
    weak, strong = _UnionFind(n), _UnionFind(n)

    by_entity: dict = {}
    last_on_host: dict = {}
    for i, a in enumerate(alerts):
        for kind, value in a.get("entities") or []:
            if kind not in LINK_KINDS or (kind == "process" and value in GENERIC_PROCESSES):
                continue
            for j in by_entity.get((kind, value), []):
                if a["ts"] - alerts[j]["ts"] <= ENTITY_WINDOW_SECONDS:
                    weak.union(i, j)
                    strong.union(i, j)
            by_entity.setdefault((kind, value), []).append(i)
        if not a.get("tactic"):
            continue  # informational alerts are never grouped by time alone
        j = last_on_host.get(a["host"])
        if j is not None and a["ts"] - alerts[j]["ts"] <= host_gap:
            weak.union(i, j)
        last_on_host[a["host"]] = i

    groups: dict = {}
    for i in range(n):
        groups.setdefault(weak.find(i), []).append(i)

    incidents = []
    for members in groups.values():
        members_alerts = [alerts[i] for i in members]
        chains: dict = {}
        for i in members:
            chains.setdefault(strong.find(i), []).append(alerts[i])
        chain_list = [c for c in chains.values() if len(c) > 1]
        score, breakdown = score_breakdown(members_alerts, chain_list)
        tactics_in_order = [
            t for t in TACTIC_ORDER if any(a.get("tactic") == t for a in members_alerts)
        ]
        key = min(a["id"] for a in members_alerts)
        worst = max(members_alerts, key=lambda a: SEVERITY_ORDER[a["severity"]])["severity"]
        title = classify(set(tactics_in_order))
        entities, seen_e = [], set()
        for a in members_alerts:
            for kind, value in a.get("entities") or []:
                if (kind, value) not in seen_e and kind in ("process", "ip", "user", "device"):
                    seen_e.add((kind, value))
                    entities.append({"kind": kind, "value": value})

        # Determine how this incident is linked: cross-host entity sharing is the strongest signal.
        hosts = sorted({a["host"] for a in members_alerts})
        sources = {a.get("source", "agent") for a in members_alerts}
        if len(members_alerts) == 1:
            linked_by = "single alert"
        elif len(hosts) > 1 and chain_list:
            linked_by = "shared program/address/account across hosts (cross-host correlation)"
        elif chain_list:
            linked_by = "shared program/address/account"
        else:
            linked_by = "same host, close in time"

        incidents.append(
            {
                "key": key,
                "id": f"INC-{key}",
                "title": title,
                "score": score,
                "priority": priority_for(score),
                "severity": worst,
                "status": states.get(key, "open"),
                "hosts": hosts,
                "sources": sorted(sources),
                "start": members_alerts[0]["ts"],
                "end": members_alerts[-1]["ts"],
                "alert_ids": [a["id"] for a in members_alerts],
                "rules": sorted({a["rule"] for a in members_alerts}),
                "techniques": sorted({a["mitre"] for a in members_alerts if a.get("mitre")}),
                "tactics": [TACTIC_LABEL[t] for t in tactics_in_order],
                "linked_by": linked_by,
                "entities": entities[:12],
                "score_breakdown": breakdown,
                "next_steps": NEXT_STEPS.get(title, NEXT_STEPS["Suspicious activity"]),
                "alerts": members_alerts,
            }
        )
    return sorted(incidents, key=lambda i: (-i["score"], -i["end"]))


def _row_to_alert(row) -> dict:
    return {
        "id": row["id"],
        "ts": row["ts"],
        "severity": row["severity"],
        "rule": row["rule"],
        "host": row["host"],
        "summary": row["summary"],
        "mitre": row["mitre"],
        "tactic": row["tactic"],
        "entities": json.loads(row["entities"]) if row["entities"] else [],
        "enrichment": json.loads(row["enrichment"]) if row["enrichment"] else [],
    }


def current_incidents(days: float = 7) -> list[dict]:
    rows = alerts_since(time.time() - days * 86400)
    return build_incidents([_row_to_alert(r) for r in rows], get_incident_states())


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def summarize_incident(inc: dict) -> dict:
    """Compact form for lists (no alert bodies)."""
    return {
        "id": inc["id"],
        "priority": inc["priority"],
        "score": inc["score"],
        "title": inc["title"],
        "status": inc["status"],
        "hosts": inc["hosts"],
        "first_alert": when(inc["start"]),
        "last_alert": when(inc["end"]),
        "alert_count": len(inc["alert_ids"]),
        "stages": inc["tactics"],
        "linked_by": inc["linked_by"],
    }


def incident_detail(inc: dict) -> dict:
    out = summarize_incident(inc)
    out.update(
        {
            "why_this_priority": inc["score_breakdown"],
            "techniques": inc["techniques"],
            "entities": inc["entities"],
            "timeline": [
                {
                    "time": when(a["ts"]),
                    "alert_id": a["id"],
                    "rule": a["rule"],
                    "severity": a["severity"],
                    "mitre": a["mitre"],
                    "summary": a["summary"],
                    "reputation": a.get("enrichment") or [],
                }
                for a in inc["alerts"]
            ],
            "suggested_next_steps": inc["next_steps"],
        }
    )
    return out
