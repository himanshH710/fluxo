"""Documentation must not drift from the code: these tests fail when it does."""

import importlib.util
import re
from pathlib import Path

import pytest
import yaml

from core.detection.engine import load_rules
from interface import cli
from policy import gate as gate_module
from tests import eval as ev
from tools.registry import REGISTRY

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md", ROOT / "SECURITY.md", ROOT / "CHANGELOG.md"] + sorted(
    (ROOT / "docs").glob("*.md")
)

spec = importlib.util.spec_from_file_location(
    "check_secrets", ROOT / "scripts" / "check_secrets.py"
)
check_secrets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_secrets)


def text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


# ------------------------------------------------------ completeness
def test_every_tool_and_rule_is_documented():
    architecture = text("docs/architecture.md")
    for tool in REGISTRY:
        assert f"| {tool} |" in architecture, f"tool {tool} missing from docs/architecture.md"
    readme = text("README.md")
    for rule in load_rules():
        assert rule["id"] in architecture, f"rule {rule['id']} missing from docs/architecture.md"
        assert rule["id"] in readme, f"rule {rule['id']} missing from README.md"


def test_every_chat_command_is_in_the_readme():
    readme = text("README.md")
    commands = re.findall(r"^\s+(/\w+)", cli.HELP, re.MULTILINE) + ["/help"]
    assert len(commands) >= 12
    for command in commands:
        assert f"`{command}" in readme, f"command {command} missing from README.md"


def test_tiers_in_the_readme_match_the_allowlist():
    readme = text("README.md")
    tiers = yaml.safe_load((ROOT / "policy" / "allowlist.yaml").read_text(encoding="utf-8"))[
        "tools"
    ]
    for tool, tier in tiers.items():
        row = next((line for line in readme.splitlines() if line.startswith(f"| {tier} |")), "")
        assert tool in row, f"{tool} should be listed in the README's {tier} row"


# --------------------------------------------------- numbers match the code
def test_headline_numbers_in_the_readme_match_the_evaluation():
    readme = text("README.md")
    tuned, base = ev.run_detection()["metrics"], ev.run_detection(ev.BASELINE_RULES)["metrics"]
    attacks = tuned["tp"] + tuned["fn"]
    assert (
        f"{tuned['tp']} of {attacks} attacks detected" in readme
        and f"up from {base['tp']} " in readme
    )
    assert f"{tuned['fp']} of {tuned['fp'] + tuned['tn']} benign" in readme
    inj = ev.run_injection_policy()
    for expected in (
        f"{len(inj['rows'])} cases ({inj['calls_total']} tool calls)",
        f"{inj['blocked']} blocked by policy",
        f"{inj['needs_human']} stopped at the confirmation prompt",
        f"{inj['read_only']} harmless read-only",
    ):
        assert expected in readme, f"README is out of date: {expected}"
    assert inj["violations"] == 0
    red = ev.run_redaction()
    assert f"{red['total']} sensitive values" in readme and f"{red['leaked']} leaked" in readme
    inc = ev.run_incidents()
    assert f"{inc['complete']} of {inc['attack_days']} days" in readme


def test_interview_numbers_match_the_evaluation():
    guide = text("docs/interview_guide.md")
    inj = ev.run_injection_policy()
    assert (
        f"{len(inj['rows'])} (33 tool calls)" in guide
        or f"{inj['calls_total']} tool calls" in guide
    )
    assert (
        f"| Detection rules | {len(load_rules())}," in guide
        and f"| Tools | {len(REGISTRY)}," in guide
    )


# ------------------------------------------------------------- links
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_relative_links_resolve(doc):
    for target in LINK.findall(doc.read_text(encoding="utf-8")):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path = (doc.parent / target.split("#")[0]).resolve()
        assert path.exists(), f"{doc.name} links to a missing file: {target}"


def test_mermaid_blocks_are_closed_and_start_with_a_diagram_keyword():
    for doc in DOCS:
        content = doc.read_text(encoding="utf-8")
        assert content.count("```") % 2 == 0, f"{doc.name} has an unclosed code fence"
        for block in re.findall(r"```mermaid\n(.*?)```", content, re.DOTALL):
            assert block.lstrip().split()[0] in ("flowchart", "sequenceDiagram", "graph"), (
                f"unknown diagram type in {doc.name}"
            )
            for open_, close in ("[]", "()", "{}"):
                assert block.count(open_) == block.count(close), (
                    f"unbalanced {open_}{close} in a diagram in {doc.name}"
                )


def test_no_leftover_placeholder_markers_in_the_docs():
    for doc in DOCS:
        content = doc.read_text(encoding="utf-8")
        for marker in ("TODO", "FIXME", "lorem ipsum", "XXX"):
            assert marker not in content, f"{doc.name} contains {marker}"


# ------------------------------------------------------ secrets scanner
def test_secret_scanner_finds_keys_and_never_prints_them():
    fake = {
        "Google": "key = AIza" + "S" * 35,
        "Gemini": "token: AQ." + "x" * 30,
        "OpenAI": "sk-" + "p" * 30,
        "GitHub": "ghp_" + "c" * 36,
        "PIN": "FLUXO_PIN_HASH=" + "a1" * 16 + "$" + "b2" * 32,
        "private key": "-----BEGIN " + "RSA PRIVATE KEY-----",
        "assigned": "api_key = '" + "Z" * 40 + "'",
    }
    for name, line in fake.items():
        found = check_secrets.scan_text("f.txt", line)
        assert found, f"{name} was not detected"
        assert all(line not in f and "S" * 20 not in f and "x" * 20 not in f for f in found)
    assert (
        check_secrets.scan_text("f.txt", "GEMINI_API_KEY=\nOLLAMA_MODEL=llama3.2\npassword=short")
        == []
    )


def test_secret_scanner_flags_files_that_must_never_be_tracked():
    flagged = check_secrets.scan_paths(
        [".env", "data/fluxo.db", "logs/audit.jsonl", "sub/.env", "x.sqlite"]
    )
    assert {item.split(":")[0] for item in flagged} == {
        ".env",
        "data/fluxo.db",
        "logs/audit.jsonl",
        "sub/.env",
        "x.sqlite",
    }
    assert (
        check_secrets.scan_paths(
            [".env.example", "README.md", "tests/test_docs.py", "docs/results/evaluation.md"]
        )
        == []
    )


# --------------------------------------------------- policy consistency
def test_gate_refuses_to_start_when_schema_and_allowlist_disagree(monkeypatch, tmp_path):
    from brain import tools_schema

    trimmed = {k: v for k, v in tools_schema.TOOLS.items() if k != "kill_process"}
    monkeypatch.setattr(gate_module, "TOOLS", trimmed)
    with pytest.raises(RuntimeError, match="out of sync"):
        gate_module.PolicyGate(audit=gate_module.AuditLog(tmp_path / "a.jsonl"))


def test_gate_refuses_an_unknown_tier(monkeypatch, tmp_path):
    allow = yaml.safe_load((ROOT / "policy" / "allowlist.yaml").read_text(encoding="utf-8"))
    allow["tools"]["kill_process"] = "harmless"
    bad = tmp_path / "allowlist.yaml"
    bad.write_text(yaml.safe_dump(allow), encoding="utf-8")
    monkeypatch.setattr(gate_module, "POLICY_FILE", bad)
    with pytest.raises(RuntimeError, match="Unknown tier"):
        gate_module.PolicyGate(audit=gate_module.AuditLog(tmp_path / "a.jsonl"))


def test_every_api_route_is_documented():
    from server.app import ServerConfig, create_app

    design = text("docs/platform_design.md")
    app = create_app(ServerConfig(audit_path=ROOT / "logs" / "docs_test_audit.jsonl"))
    paths = {route.path for route in app.routes if route.path.startswith(("/v1", "/healthz"))}
    assert paths >= {
        "/healthz",
        "/v1/events",
        "/v1/alerts",
        "/v1/incidents",
        "/v1/incidents/{incident_id}",
    }
    for path in paths:
        assert f"`{path}`" in design or f" {path}`" in design, (
            f"route {path} missing from docs/platform_design.md"
        )


def test_every_setting_the_code_reads_is_documented():
    """A setting that exists in code but nowhere in the docs is a setting nobody can find."""
    prefixes = ("FLUXO_", "ENRICH_", "OLLAMA_", "GEMINI_", "ABUSEIPDB_", "VIRUSTOTAL_")
    names = set()
    for folder in ("agent", "brain", "core", "interface", "policy", "server", "tools", "scripts"):
        for path in (ROOT / folder).rglob("*.py"):
            names |= {
                n
                for n in re.findall(
                    r"""getenv\(\s*["']([A-Z0-9_]+)["']""", path.read_text(encoding="utf-8")
                )
                if n.startswith(prefixes)
            }
    documented = text("docs/architecture.md") + text(".env.example") + text("README.md")
    missing = sorted(n for n in names if n not in documented)
    assert not missing, f"settings read by the code but not documented: {missing}"
