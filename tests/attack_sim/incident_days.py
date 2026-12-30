"""Simulated 'days' that mix an attack with background noise, to test incident grouping and ranking.

Each segment is (scenario id, seconds offset, role). Alerts are produced by running every
segment through the real rules separately, so each alert's true origin is known.
"""

from dataclasses import dataclass


@dataclass
class Day:
    id: str
    title: str
    segments: list
    known_limit: str | None = None
    truth_type: str | None = None  # what the attack incident really is (for AI report evaluation)


DAYS = [
    Day(
        "D1",
        "Multi-stage intrusion among installer and app noise",
        [("A16", 0, "attack"), ("B05", 900, "benign"), ("B10", 1800, "benign")],
        truth_type="Probable ransomware-style intrusion",
    ),
    Day(
        "D2",
        "RDP brute force among installer and git clone noise",
        [("A13", 0, "attack"), ("B06", 600, "benign"), ("B09", 1500, "benign")],
        truth_type="Credential attack",
    ),
    Day(
        "D3",
        "Malware plus a bind shell by a different program, then a cloud backup",
        [("A04", 0, "attack"), ("A11", 60, "attack"), ("B14", 3600, "benign")],
        truth_type="Suspicious program opening a network backdoor",
    ),
    Day(
        "D4",
        "Ransomware, with an unrelated Spotify network listener two minutes later",
        [("A01", 0, "attack"), ("B10", 120, "benign")],
        known_limit="alerts on the same host within 5 minutes are grouped even when unrelated",
        truth_type="Mass file modification (possible ransomware)",
    ),
    Day(
        "D5",
        "Quiet day: benign activity only",
        [
            ("B05", 0, "benign"),
            ("B06", 1200, "benign"),
            ("B10", 2400, "benign"),
            ("B14", 3600, "benign"),
            ("B15", 4800, "benign"),
            ("B12", 6000, "benign"),
            ("B13", 7200, "benign"),
        ],
    ),
    Day(
        "D6",
        "Malicious startup entry followed by a data upload",
        [("A18", 0, "attack"), ("A19", 120, "attack"), ("B13", 4000, "benign")],
        truth_type="Possible data exfiltration",
    ),
    Day(
        "D7",
        "USB drive inserted, then mass file changes",
        [("A20", 0, "attack"), ("A01", 90, "attack")],
        truth_type="Probable ransomware-style intrusion",
    ),
    Day(
        "D8",
        "Multi-source attack: Suricata C2 beacon from same IP as Linux brute force",
        [("A23", 0, "attack"), ("A13", 60, "attack")],
        truth_type="Credential attack",
    ),
]
