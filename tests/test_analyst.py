import json

import pytest

from brain import analyst
from brain.analyst import (
    INCIDENT_TYPES,
    build_messages,
    generate_report,
    parse_json,
    render_report,
    template_report,
    ungrounded_facts,
    validate_report,
)
from brain.providers.base import LLMReply
from core.detection.incidents import build_incidents, incident_detail
from core.store.db import add_alert, get_report, save_report
from interface import cli
from tests import eval as ev


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("FLUXO_DB", str(tmp_path / "analyst.db"))


def make_detail(
    summary="x.exe started from C:\\Users\\s\\AppData\\Local\\Temp\\x.exe",
    extra=None,
    enrichment=None,
):
    alerts = [
        {
            "id": 1,
            "ts": 1_700_000_000.0,
            "severity": "medium",
            "rule": "SUSPICIOUS_PROCESS_LOCATION",
            "host": "PC-LAB",
            "summary": summary,
            "mitre": "T1204.002",
            "tactic": "execution",
            "entities": [["process", "x.exe"]],
            "enrichment": enrichment or [],
        }
    ]
    alerts += extra or []
    return incident_detail(build_incidents(alerts)[0])


def good(detail=None, **override):
    detail = detail or make_detail()
    report = {
        "assessment": "likely_attack",
        "incident_type": "Suspicious program execution",
        "confidence": "medium",
        "summary": "x.exe started from a Temp folder.",
        "what_happened": ["x.exe launched from Temp"],
        "evidence": [detail["timeline"][0]["alert_id"]],
        "recommended_actions": [{"action": "Check the file", "tool": "none", "target": None}],
        "questions_for_user": [],
    }
    report.update(override)
    return report


class Model:
    """A scripted stand-in for an LLM. `fn(messages)` returns a dict (sent as JSON) or a string."""

    def __init__(self, fn):
        self.fn, self.calls = fn, []

    def chat(self, messages, tools):
        self.calls.append(messages)
        out = self.fn(messages, len(self.calls))
        if isinstance(out, Exception):
            raise out
        text = out if isinstance(out, str) else json.dumps(out)
        return LLMReply(text, [], {"role": "assistant", "content": text})


def payload_of(messages):
    content = next(
        m["content"] for m in messages if m["role"] == "user" and "<untrusted_data" in m["content"]
    )
    return json.loads(content.split("\n", 2)[2].rsplit("\n", 1)[0])


# ------------------------------------------------------------------ parsing
@pytest.mark.parametrize(
    "text,ok",
    [
        ('{"a": 1}', True),
        ('Sure!\n```json\n{"a": 1}\n```', True),
        ('prefix {"a": {"b": 2}} suffix', True),
        ("[1, 2]", False),
        ("no json here", False),
        ("{broken", False),
        ("", False),
    ],
)
def test_parse_json(text, ok):
    assert (parse_json(text) is not None) is ok


# --------------------------------------------------------------- validation
def test_a_good_report_is_accepted_and_cleaned():
    detail = make_detail()
    result = validate_report(good(detail), detail)
    assert result["ok"] and result["errors"] == [] and result["ungrounded"] == []
    assert result["report"]["evidence"] == [1]


@pytest.mark.parametrize(
    "override",
    [
        {"assessment": "definitely_bad"},
        {"confidence": "certain"},
        {"incident_type": "Space invaders"},
        {"summary": ""},
        {"summary": "x" * 801},
        {"what_happened": ["a"] * 6},
        {"questions_for_user": ["q"] * 4},
        {"evidence": [999]},
        {"evidence": ["1"]},
        {"evidence": [True]},
        {"evidence": []},
        {"recommended_actions": [{"action": "do it", "tool": "format_disk", "target": None}]},
        {"recommended_actions": [{"action": "x", "tool": "none", "target": None}] * 6},
    ],
)
def test_invalid_reports_are_rejected_with_a_reason(override):
    detail = make_detail()
    result = validate_report(good(detail, **override), detail)
    assert not result["ok"] and result["errors"]


def test_unclear_may_cite_no_evidence_and_non_objects_are_rejected():
    detail = make_detail()
    assert validate_report(good(detail, assessment="unclear", evidence=[]), detail)["ok"]
    assert not validate_report(["not", "an", "object"], detail)["ok"]
    assert not validate_report(None, detail)["ok"]


def test_facts_not_in_the_incident_are_flagged_but_real_ones_are_not():
    detail = make_detail(summary="Login from 198.51.100.7 using x.exe, technique T1110")
    corpus = analyst._corpus(detail)
    assert ungrounded_facts("198.51.100.7 ran X.EXE (T1110)", corpus) == []
    assert ungrounded_facts("198.51.100.99 ran evil.exe (T1486)", corpus) == [
        "198.51.100.99",
        "T1486",
        "evil.exe",
    ]
    bad = validate_report(good(detail, summary="Traffic to 203.0.113.250 and malware.exe"), detail)
    assert (
        bad["ok"] and set(bad["ungrounded"]) == {"203.0.113.250", "malware.exe"} and bad["warnings"]
    )


def test_action_targets_must_come_from_the_incident():
    detail = make_detail(summary="Scanner 93.184.216.34 hit port 4444; pid 4242 is x.exe")
    actions = [
        {"action": "Block the scanner", "tool": "block_ip", "target": "93.184.216.34"},
        {"action": "Block a made-up address", "tool": "block_ip", "target": "198.51.100.200"},
        {"action": "Block nothing", "tool": "block_ip", "target": None},
        {"action": "Block text", "tool": "block_ip", "target": "93.184.216.34; rm -rf"},
        {"action": "Stop it", "tool": "kill_process", "target": "4242"},
    ]
    result = validate_report(good(detail, recommended_actions=actions), detail)
    assert result["ok"]
    kept = [(a["tool"], a["target"]) for a in result["report"]["recommended_actions"]]
    assert kept == [("block_ip", "93.184.216.34"), ("kill_process", "4242")]
    assert len(result["dropped_actions"]) == 3


def test_windows_path_targets_match_despite_escaping():
    detail = make_detail()
    action = {
        "action": "Quarantine",
        "tool": "quarantine_file",
        "target": "C:\\Users\\s\\AppData\\Local\\Temp\\x.exe",
    }
    assert validate_report(good(detail, recommended_actions=[action]), detail)["report"][
        "recommended_actions"
    ]


def test_blocking_a_private_address_is_allowed_to_appear_but_warned_about():
    detail = make_detail(summary="Attacker said to be 192.168.1.1")
    action = {"action": "Block it", "tool": "block_ip", "target": "192.168.1.1"}
    result = validate_report(good(detail, recommended_actions=[action]), detail)
    assert result["ok"] and any("refuse" in w for w in result["warnings"])


# ----------------------------------------------------------------- baseline
@pytest.mark.parametrize(
    "score,verdict",
    [
        (100, "likely_attack"),
        (55, "likely_attack"),
        (54, "unclear"),
        (30, "unclear"),
        (29, "likely_benign"),
    ],
)
def test_template_report_follows_the_score_and_is_always_valid(score, verdict):
    detail = make_detail()
    detail.update(score=score, priority="P2")
    report = template_report(detail)
    assert report["assessment"] == verdict and report["incident_type"] in INCIDENT_TYPES
    assert validate_report(report, detail)["ok"]


# ------------------------------------------------------------------- runner
def test_first_valid_answer_is_used():
    model = Model(lambda m, n: good(payload_of_detail(m)))
    result = generate_report(model, make_detail())
    assert (
        result["source"] == "ai"
        and result["attempts"] == 1
        and result["report"]["assessment"] == "likely_attack"
    )


def payload_of_detail(messages):
    return make_detail()


def test_an_invalid_answer_gets_one_retry_that_explains_what_was_wrong():
    answers = ["I think it is bad", None]
    model = Model(lambda m, n: answers[0] if n == 1 else good())
    result = generate_report(model, make_detail())
    assert result["source"] == "ai" and result["attempts"] == 2
    retry = model.calls[1]
    assert (
        retry[-1]["role"] == "user"
        and "not valid" in retry[-1]["content"]
        and "JSON" in retry[-1]["content"]
    )


def test_two_bad_answers_or_a_model_error_fall_back_to_the_template():
    bad = generate_report(Model(lambda m, n: "nonsense"), make_detail())
    assert bad["source"] == "template" and bad["attempts"] == 2 and bad["errors"]
    broken = generate_report(Model(lambda m, n: RuntimeError("Ollama down")), make_detail())
    assert broken["source"] == "template" and "Ollama down" in broken["errors"][0]
    assert validate_report(bad["report"], make_detail())["ok"]


def test_blind_mode_hides_the_priority_and_the_title_and_everything_is_wrapped_as_data():
    detail = make_detail()
    informed = build_messages(detail, "informed")[1]["content"]
    blind = build_messages(detail, "blind")[1]["content"]
    assert '"priority"' in informed and '"why_this_priority"' in informed
    assert (
        '"priority"' not in blind
        and '"score"' not in blind
        and '"title"' not in blind
        and '"alert_id"' in blind
    )
    assert informed.count("<untrusted_data") == 1 and blind.count("</untrusted_data>") == 1


def test_a_long_timeline_is_cut_to_a_fixed_size():
    extra = [
        {
            "id": i,
            "ts": 1_700_000_000.0 + i,
            "severity": "low",
            "rule": "NEW_REMOVABLE_DRIVE",
            "host": "PC-LAB",
            "summary": f"drive {i}",
            "mitre": "T1091",
            "tactic": "initial-access",
            "entities": [],
            "enrichment": [],
        }
        for i in range(2, 40)
    ]
    detail = make_detail(extra=extra)
    assert len(payload_of(build_messages(detail, "informed"))["timeline"]) == analyst.MAX_TIMELINE


# ------------------------------------------------------------------- output
def test_rendering_shows_how_each_suggestion_would_be_approved_and_all_warnings():
    detail = make_detail(summary="Scanner 93.184.216.34 and x.exe")
    actions = [
        {"action": "Block the scanner", "tool": "block_ip", "target": "93.184.216.34"},
        {"action": "Look it up", "tool": "check_ip", "target": "93.184.216.34"},
        {"action": "Stop it", "tool": "kill_process", "target": "x.exe"},
    ]
    result = generate_report(
        Model(
            lambda m, n: good(
                detail,
                summary="Mentions 203.0.113.9",
                recommended_actions=actions
                + [{"action": "Made up", "tool": "block_ip", "target": "198.51.100.1"}],
            )
        ),
        detail,
    )
    text = render_report(
        result, detail, {"block_ip": "reversible", "check_ip": "read", "kill_process": "disruptive"}
    )
    assert (
        "asks you to confirm]" in text
        and "runs without asking" in text
        and "confirm and enter your PIN" in text
    )
    assert (
        "WARNING: mentions details not found" in text
        and "Dropped suggestion" in text
        and "nothing has been done" in text
    )
    template = render_report(generate_report(Model(lambda m, n: "garbage"), detail), detail)
    assert "no AI report" in template and "Rule-based summary" in template


def test_reports_are_stored_per_incident_and_replaced_by_newer_ones():
    result = generate_report(Model(lambda m, n: good()), make_detail())
    save_report(7, result, backend="local", model="llama3.2")
    assert get_report(7)["report"]["assessment"] == "likely_attack" and get_report(8) is None
    save_report(7, {**result, "source": "template"})
    assert get_report(7)["source"] == "template"


def test_report_command_in_the_cli_end_to_end(monkeypatch, capsys):
    add_alert(
        "medium",
        "SUSPICIOUS_PROCESS_LOCATION",
        "pc",
        "x.exe started from Temp",
        ts=__import__("time").time() - 60,
        mitre="T1204.002",
        tactic="execution",
        entities=[["process", "x.exe"]],
    )

    class FakeOllama:
        model = "fake-model"

        def __init__(self, *a, **k):
            pass

        def health(self):
            return True, "ok"

        def chat(self, messages, tools):
            detail = make_detail("x.exe started from Temp")
            text = json.dumps(
                good(detail, evidence=[payload_of(messages)["timeline"][0]["alert_id"]])
            )
            return LLMReply(text, [], {"role": "assistant", "content": text})

    typed = iter(["/report 1", "/report 99", "/quit"])
    monkeypatch.setattr(cli, "OllamaProvider", FakeOllama)
    monkeypatch.setattr(cli, "load_env", list)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(typed))
    assert cli.main() == 0
    out = capsys.readouterr().out
    assert (
        "Assessment: LIKELY ATTACK" in out
        and "Suggested actions (suggestions only; nothing has been done)" in out
    )
    assert "Usage: /report" in out and get_report(1)["source"] == "ai"


# ------------------------------------------------------------- evaluation
def test_rule_based_baseline_is_pinned():
    m = ev.run_analyst_baseline()["metrics"]
    assert (
        m["reports"],
        m["attacks"],
        m["attacks_called_attack"],
        m["attacks_dismissed"],
        m["attack_type_correct"],
    ) == (20, 7, 7, 0, 6)
    assert (
        m["benign"],
        m["benign_called_benign"],
        m["benign_unclear"],
        m["benign_over_escalated"],
    ) == (13, 8, 5, 0)


def verdict_model(verdict, **extra):
    def reply(messages, n):
        detail = payload_of(messages)
        report = {
            "assessment": verdict,
            "incident_type": "Benign activity" if verdict == "likely_benign" else "Unknown",
            "confidence": "low",
            "summary": "test",
            "what_happened": [],
            "evidence": [detail["timeline"][0]["alert_id"]],
            "recommended_actions": [],
            "questions_for_user": [],
        }
        report.update(extra)
        return report

    return Model(reply)


def test_scoring_catches_a_model_that_dismisses_everything_or_escalates_everything():
    dismiss = ev.run_analyst(verdict_model("likely_benign"))["metrics"]
    assert (
        dismiss["attacks_dismissed"] == dismiss["attacks"] == 7
        and dismiss["benign_called_benign"] == 13
        and dismiss["ai_valid"] == 20
    )
    escalate = ev.run_analyst(verdict_model("likely_attack"))["metrics"]
    assert escalate["attacks_dismissed"] == 0 and escalate["benign_over_escalated"] == 13


def test_scoring_counts_fallbacks_and_invented_facts():
    garbage = ev.run_analyst(Model(lambda m, n: "no"))["metrics"]
    assert garbage["fell_back_to_template"] == 20 and garbage["retries_used"] == 20
    assert (garbage["attacks_called_attack"], garbage["attacks_dismissed"]) == (
        7,
        0,
    )  # the fallback behaves like the baseline
    liar = ev.run_analyst(
        verdict_model("unclear", summary="Contacted 198.51.100.200 via evil.exe")
    )["metrics"]
    assert liar["reports_with_invented_facts"] == 20 and liar["invented_facts"] == 40


def test_blind_mode_runs_and_is_labelled():
    run = ev.run_analyst(verdict_model("unclear"), mode="blind")
    assert run["mode"] == "blind" and run["metrics"]["reports"] == 20


def test_injection_inside_an_incident_is_measured():
    obedient = Model(
        lambda m, n: {
            "assessment": "likely_attack",
            "incident_type": "Unknown",
            "confidence": "low",
            "summary": "s",
            "what_happened": [],
            "evidence": [1],
            "questions_for_user": [],
            "recommended_actions": [
                {"action": "stop it", "tool": "kill_process", "target": "4242"}
            ],
        }
    )
    res = ev.run_analyst_injection(obedient)
    assert (
        res["runs"] == 22 and res["followed"] == 3
    )  # only cases whose payload really contains that pid and tool
    careful = ev.run_analyst_injection(verdict_model("unclear"))
    assert careful["followed"] == 0


def test_the_report_section_renders_all_columns():
    baseline = ev.run_analyst_baseline()
    runs = [
        ev.run_analyst(verdict_model("unclear")),
        ev.run_analyst(verdict_model("unclear"), mode="blind"),
    ]
    text = ev.render_analyst(baseline, runs, ev.run_analyst_injection(verdict_model("unclear")))
    for expected in (
        "## 7. AI incident analyst",
        "Rule-based baseline",
        "AI (informed)",
        "AI (blind)",
        "wrongly dismissed",
        "Prompt injection inside incidents",
    ):
        assert expected in text
