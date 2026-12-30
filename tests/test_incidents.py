import time

import pytest

from agent import run as agent_run
from core.detection import incidents as inc_module
from core.detection.engine import DetectionEngine, extract_entities, load_rules
from core.detection.incidents import (
    build_incidents,
    classify,
    incident_detail,
    priority_for,
    summarize_incident,
)
from core.store.db import add_alert, get_actions
from interface import cli
from policy.audit import AuditLog
from policy.gate import PolicyGate
from tools.query.recent_incidents import get_incident, recent_incidents
from tools.registry import REGISTRY
from tools.response.update_incident import update_incident


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "inc.db"))


def A(
    i,
    ts,
    rule,
    severity,
    tactic,
    entities=(),
    host="pc",
    mitre="T1",
    enrichment=None,
    source="agent",
):
    return {
        "id": i,
        "ts": ts,
        "severity": severity,
        "rule": rule,
        "host": host,
        "summary": rule,
        "mitre": mitre,
        "tactic": tactic,
        "entities": [list(e) for e in entities],
        "enrichment": enrichment or [],
        "source": source,
    }


def VT(malicious, total=70):
    return {"kind": "file_hash", "status": "ok", "malicious": malicious, "engines_total": total}


# ---------------------------------------------------------------- grouping
def test_shared_program_links_a_chain_and_earns_the_chain_bonus():
    alerts = [
        A(1, 0, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution", [("process", "dropper.exe")]),
        A(
            2,
            30,
            "NEW_LISTENING_PORT",
            "medium",
            "command-and-control",
            [("process", "dropper.exe")],
        ),
        A(3, 70, "MASS_FILE_CHANGE", "critical", "impact", [("folder", "/w")]),
    ]
    [incident] = build_incidents(alerts)
    assert (
        incident["priority"] == "P1" and incident["title"] == "Probable ransomware-style intrusion"
    )
    assert incident["linked_by"] == "shared program/address/account" and incident["id"] == "INC-1"
    assert any("attack order" in line for line in incident["score_breakdown"])


def test_unrelated_alerts_close_in_time_group_but_do_not_look_like_an_attack_chain():
    alerts = [
        A(1, 0, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution", [("process", "setup.exe")]),
        A(
            2,
            100,
            "NEW_LISTENING_PORT",
            "medium",
            "command-and-control",
            [("process", "spotify.exe")],
        ),
    ]
    [incident] = build_incidents(alerts)
    assert incident["linked_by"] == "same host, close in time"
    assert incident["priority"] == "P3" and not any(
        "attack order" in line for line in incident["score_breakdown"]
    )


def test_time_gap_splits_incidents_and_entities_link_across_hours_but_not_days():
    a = lambda i, ts, host="pc": A(
        i, ts, "R", "medium", "execution", [("ip", "198.51.100.5")], host=host
    )
    assert (
        len(build_incidents([a(1, 0), a(2, 4000)], host_gap=300)) == 1
    )  # same IP, 67 minutes apart: linked
    assert (
        len(build_incidents([a(1, 0), a(2, 2 * 86400)], host_gap=300)) == 2
    )  # two days apart: separate
    plain = lambda i, ts: A(i, ts, "R", "medium", "execution", [])
    assert len(build_incidents([plain(1, 0), plain(2, 200)], host_gap=300)) == 1
    assert len(build_incidents([plain(1, 0), plain(2, 900)], host_gap=300)) == 2


def test_generic_program_names_and_informational_alerts_do_not_link():
    generic = [
        A(1, 0, "R", "medium", "execution", [("process", "python.exe")]),
        A(2, 5000, "R", "medium", "command-and-control", [("process", "python.exe")]),
    ]
    assert len(build_incidents(generic)) == 2
    info = [
        A(1, 0, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution"),
        A(2, 10, "MASS_FILE_CREATE", "low", None),
    ]
    assert len(build_incidents(info)) == 2  # an untagged low alert never joins by time alone


def test_separate_hosts_stay_separate_unless_they_share_an_entity():
    alerts = [
        A(1, 0, "R", "high", "credential-access", [("ip", "198.51.100.9")], host="pc1"),
        A(2, 60, "R", "high", "credential-access", [("ip", "198.51.100.9")], host="pc2"),
    ]
    [incident] = build_incidents(alerts)
    assert incident["hosts"] == ["pc1", "pc2"]
    assert (
        incident["linked_by"]
        == "shared program/address/account across hosts (cross-host correlation)"
    )
    assert (
        len(
            build_incidents(
                [A(1, 0, "R", "high", None, host="pc1"), A(2, 60, "R", "high", None, host="pc2")]
            )
        )
        == 2
    )


def test_cross_host_entity_gets_cross_host_bonus_in_scoring():
    # Same IP on two hosts should score higher than on one host.
    single_host = build_incidents(
        [
            A(
                1,
                0,
                "R",
                "high",
                "credential-access",
                [("ip", "198.51.100.9")],
                host="pc1",
                mitre="T1110",
            ),
            A(
                2,
                60,
                "R",
                "high",
                "credential-access",
                [("ip", "198.51.100.9")],
                host="pc1",
                mitre="T1110",
            ),
        ]
    )
    cross_host = build_incidents(
        [
            A(
                1,
                0,
                "R",
                "high",
                "credential-access",
                [("ip", "198.51.100.9")],
                host="pc1",
                mitre="T1110",
            ),
            A(
                2,
                60,
                "R",
                "high",
                "credential-access",
                [("ip", "198.51.100.9")],
                host="pc2",
                mitre="T1110",
            ),
        ]
    )
    assert cross_host[0]["score"] > single_host[0]["score"]
    assert (
        cross_host[0]["linked_by"]
        == "shared program/address/account across hosts (cross-host correlation)"
    )


def test_multi_source_corroboration_bonus():
    # Three different sources on the same IP should get the cross-source bonus.
    alerts = [
        A(
            1,
            0,
            "SURICATA_C2",
            "high",
            "command-and-control",
            [("ip", "198.51.100.9")],
            host="pc1",
            source="suricata",
            mitre="T1071",
        ),
        A(
            2,
            30,
            "SUSPICIOUS_PROCESS_LOCATION",
            "medium",
            "execution",
            [("process", "dropper.exe")],
            host="pc1",
            source="windows-agent",
            mitre="T1204.002",
        ),
        A(
            3,
            60,
            "FAILED_LOGON_BURST",
            "high",
            "credential-access",
            [("ip", "198.51.100.9")],
            host="pc2",
            source="linux-agent",
            mitre="T1110",
        ),
    ]
    [incident] = build_incidents(alerts)
    assert incident["sources"] == ["linux-agent", "suricata", "windows-agent"]
    assert (
        incident["linked_by"]
        == "shared program/address/account across hosts (cross-host correlation)"
    )
    # 3 sources: +10 cross-source bonus, plus cross-host entity bonus
    bonus_lines = [l for l in incident["score_breakdown"] if "sources" in l or "across hosts" in l]
    assert any("3 monitoring sources" in l for l in bonus_lines)
    assert any("across hosts" in l for l in bonus_lines)


def test_cross_host_multi_stage_chain():
    # Suricata C2 and Linux failed logons share an IP across hosts → cross-host correlation
    # with multi-source corroboration. Tactics span command-and-control → credential-access.
    alerts = [
        A(
            1,
            0,
            "SURICATA_C2",
            "high",
            "command-and-control",
            [("ip", "198.51.100.9")],
            host="sensor1",
            source="suricata",
            mitre="T1071",
        ),
        A(
            2,
            30,
            "FAILED_LOGON_BURST",
            "high",
            "credential-access",
            [("ip", "198.51.100.9")],
            host="pc2",
            source="linux-agent",
            mitre="T1110",
        ),
    ]
    [incident] = build_incidents(alerts)
    assert incident["priority"] == "P2"
    assert (
        incident["linked_by"]
        == "shared program/address/account across hosts (cross-host correlation)"
    )
    assert incident["sources"] == ["linux-agent", "suricata"]
    assert any("across hosts" in l for l in incident["score_breakdown"])
    assert any("sources" in l for l in incident["score_breakdown"])


# ----------------------------------------------------------------- scoring
@pytest.mark.parametrize(
    "score,label",
    [
        (100, "P1"),
        (80, "P1"),
        (79, "P2"),
        (55, "P2"),
        (54, "P3"),
        (30, "P3"),
        (29, "P4"),
        (0, "P4"),
    ],
)
def test_priority_boundaries(score, label):
    assert priority_for(score) == label


def test_very_bad_reputation_raises_a_medium_alert_to_high_and_clean_files_lower_it():
    bad = A(1, 0, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution", enrichment=[VT(48)])
    clean = A(2, 99999, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution", enrichment=[VT(0)])
    plain = A(3, 199999, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution")
    scores = {i["alert_ids"][0]: i for i in build_incidents([bad, clean, plain])}
    assert (
        scores[1]["score"] == 65 and scores[1]["priority"] == "P2"
    )  # 55 raised + 10 bad reputation
    assert scores[2]["score"] == 20 and scores[2]["priority"] == "P4"  # known-clean installer
    assert scores[3]["score"] == 30 and scores[3]["priority"] == "P3"
    assert any("very bad reputation" in line for line in scores[1]["score_breakdown"])


def test_ranking_status_and_key():
    alerts = [
        A(5, 0, "R", "low", "initial-access"),
        A(9, 99999, "R", "critical", "impact"),
        A(12, 199999, "R", "high", "persistence"),
    ]
    ranked = build_incidents(alerts, states={5: "closed"})
    assert [i["id"] for i in ranked] == ["INC-9", "INC-12", "INC-5"]
    assert ranked[-1]["status"] == "closed" and ranked[0]["status"] == "open"
    assert ranked[0]["key"] == 9


@pytest.mark.parametrize(
    "tactics,title",
    [
        ({"impact", "execution"}, "Probable ransomware-style intrusion"),
        ({"impact"}, "Mass file modification (possible ransomware)"),
        ({"exfiltration"}, "Possible data exfiltration"),
        ({"credential-access"}, "Credential attack"),
        ({"execution", "command-and-control"}, "Suspicious program opening a network backdoor"),
        ({"execution", "persistence"}, "Malware establishing persistence"),
        ({"persistence"}, "New startup entry"),
        ({"initial-access"}, "Removable media activity"),
        (set(), "Suspicious activity"),
    ],
)
def test_classification(tactics, title):
    assert classify(tactics) == title


def test_detail_is_explainable_and_ordered():
    alerts = [
        A(2, 30, "NEW_LISTENING_PORT", "medium", "command-and-control", [("process", "x.exe")]),
        A(1, 0, "SUSPICIOUS_PROCESS_LOCATION", "medium", "execution", [("process", "x.exe")]),
    ]
    [incident] = build_incidents(alerts)
    detail = incident_detail(incident)
    assert [t["rule"] for t in detail["timeline"]] == [
        "SUSPICIOUS_PROCESS_LOCATION",
        "NEW_LISTENING_PORT",
    ]
    assert (
        detail["why_this_priority"]
        and detail["suggested_next_steps"]
        and detail["stages"] == ["Execution", "Command and Control"]
    )
    assert "alerts" not in summarize_incident(incident)


# ------------------------------------------------------------ engine output
def test_engine_alerts_carry_tactic_and_clean_entities():
    engine = DetectionEngine(load_rules())
    event = {
        "ts": 1.0,
        "type": "listen_port_new",
        "host": "pc",
        "data": {
            "address": "0.0.0.0",
            "port": 4444,
            "process": r"C:\Temp\Dropper.EXE",
            "exposed": True,
        },
    }
    alert = engine.process([event])[0]
    assert alert["tactic"] == "command-and-control"
    assert ["process", "dropper.exe"] in alert["entities"] and ["port", "4444"] in alert["entities"]
    assert extract_entities({"type": "failed_logon", "data": {"user": "admin", "ip": "-"}}) == [
        ["user", "admin"]
    ]
    assert extract_entities({"type": "unknown_type", "data": {}}) == []


# ---------------------------------------------------- database and the tools
def seed_chain(base=None):
    base = base or time.time() - 600
    add_alert(
        "medium",
        "SUSPICIOUS_PROCESS_LOCATION",
        "pc",
        "x.exe from Temp",
        ts=base,
        mitre="T1204.002",
        tactic="execution",
        entities=[["process", "x.exe"]],
    )
    add_alert(
        "medium",
        "NEW_LISTENING_PORT",
        "pc",
        "x.exe listening",
        ts=base + 30,
        mitre="T1571",
        tactic="command-and-control",
        entities=[["process", "x.exe"]],
    )


def test_incidents_survive_the_database_round_trip_and_tools_read_them():
    seed_chain()
    listed = recent_incidents()
    assert (
        len(listed) == 1
        and listed[0]["alert_count"] == 2
        and listed[0]["stages"] == ["Execution", "Command and Control"]
    )
    key = int(listed[0]["id"].removeprefix("INC-"))
    detail = get_incident(key)
    assert len(detail["timeline"]) == 2 and detail["why_this_priority"]
    assert get_incident(99999)["status"] == "error"
    assert recent_incidents(min_priority="P1") == []


def test_update_incident_changes_status_is_journaled_and_hides_closed_incidents():
    seed_chain()
    key = int(recent_incidents()[0]["id"].removeprefix("INC-"))
    result = update_incident(key, "closed")
    assert result["status"] == "ok" and result["was"] == "open" and result["now"] == "closed"
    assert get_actions()[0]["action"] == "update_incident"
    assert recent_incidents() == [] and recent_incidents(status="closed")[0]["status"] == "closed"
    assert (
        update_incident(key, "deleted")["status"] == "error"
        and update_incident(424242, "closed")["status"] == "error"
    )


def test_gate_tiers_for_incident_tools(tmp_path):
    gate = PolicyGate(audit=AuditLog(tmp_path / "a.jsonl"))
    assert gate.evaluate("recent_incidents", {"limit": 3, "min_priority": "P2"}).allowed
    assert not gate.evaluate("recent_incidents", {"min_priority": "P9"}).allowed
    closing = gate.evaluate("update_incident", {"incident_id": 1, "status": "closed"})
    assert closing.needs_confirm and not closing.needs_pin
    assert {"recent_incidents", "get_incident", "update_incident"} <= set(REGISTRY)


# --------------------------------------------------- agent and CLI display
def test_agent_announces_new_and_changed_incidents_once():
    seed_chain(time.time() - 100)
    seen: dict = {}
    first = agent_run.announce_incidents(seen)
    assert len(first) == 1 and first[0].startswith("[INCIDENT P3]") and "2 alerts" in first[0]
    assert agent_run.announce_incidents(seen) == []
    add_alert(
        "critical",
        "MASS_FILE_CHANGE",
        "pc",
        "files",
        ts=time.time() - 50,
        tactic="impact",
        entities=[["folder", "/w"]],
    )
    changed = agent_run.announce_incidents(seen)
    assert len(changed) == 1 and "[INCIDENT P1]" in changed[0]


def test_cli_formats_the_queue_and_one_incident():
    seed_chain()
    incidents = inc_module.current_incidents()
    assert "P3" in cli.format_incident_list(incidents) and "2 alerts" in cli.format_incident_list(
        incidents
    )
    detail = cli.format_incident_detail(incidents[0])
    for expected in (
        "Why this priority",
        "Timeline",
        "Suggested next steps",
        "SUSPICIOUS_PROCESS_LOCATION",
    ):
        assert expected in detail
    assert cli.format_incident_list([]) == "No open incidents."
