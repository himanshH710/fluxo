"""Fluxo command-line assistant.

Run from the project root:  python -m interface.cli
"""

import getpass
import json
import os
from pathlib import Path

from brain.analyst import generate_report, render_report
from brain.coerce import coerce_args
from brain.envfile import load_env, placeholder_keys
from brain.providers.gemini import GeminiProvider
from brain.providers.ollama import OllamaProvider
from brain.redactor import Redactor
from brain.router import Router
from brain.textcalls import extract_text_tool_call
from brain.tools_schema import TOOLS, to_ollama
from brain.untrusted import wrap_untrusted
from core.detection.incidents import (
    current_incidents,
    incident_detail,
    summarize_incident,
)
from core.enrich.service import usage
from core.store.db import get_actions, save_report
from policy.gate import PolicyGate
from tools.registry import DESCRIBERS, REGISTRY

MAX_STEPS = 5
MAX_TOOL_CALLS_PER_TURN = 6
SYSTEM_PROMPT = (
    Path(__file__).resolve().parent.parent / "brain" / "prompts" / "system.txt"
).read_text(encoding="utf-8")
HELP = """Commands:
  /tools            list the tools the assistant may use
  /audit            check that the audit log has not been tampered with
  /cloud on|off     use the optional cloud model (redacted) or stay fully local
  /model            show which models are active and cloud usage
  /redact <text>    preview exactly what would be hidden before cloud use
  /sent             show the last redacted request sent to the cloud
  /quota            show today's reputation-lookup usage (AbuseIPDB, VirusTotal)
  /actions          list response actions taken (blocks, quarantines, stopped processes)
  /incidents        ranked incident queue (alerts grouped, scored P1-P4)
  /incident <n>     full timeline and next steps for incident INC-<n>
  /report <n>       AI analyst report for incident INC-<n> (checked for invented facts)
  /quit             exit"""
CLOUD_NOTICE = """Cloud mode sends REDACTED conversation text to Google's Gemini API.
 - IPs, usernames, computer name, e-mails, secrets and file paths are replaced by placeholders first.
 - File contents are never read or sent. Use /redact <text> to preview, /sent to review.
 - On the free tier, Google may use prompts to improve its products. Check Google's current terms.
 - If the cloud fails or hits its limit, Fluxo falls back to the local model automatically."""


def cli_confirm(description: str) -> bool:
    answer = input(f"\n[CONFIRM] Fluxo wants to run: {description}\nAllow? (y/N): ")
    return answer.strip().lower() == "y"


def cli_pin() -> str:
    return getpass.getpass("[PIN] Enter your PIN: ")


def run_turn(provider, gate, messages: list[dict], tools: list[dict]) -> str:
    """One user turn: let the model call tools (through the gate) until it answers."""
    exposed = {t["function"]["name"] for t in tools}
    calls_made = 0
    for _ in range(MAX_STEPS):
        try:
            reply = provider.chat(messages, tools)
        except RuntimeError as e:
            return f"(model error) {e}"
        if not reply.tool_calls:
            recovered = extract_text_tool_call(reply.text, exposed)
            if recovered is None:
                messages.append(reply.as_message())
                return reply.text or "(the model returned no answer)"
            # The model wrote a tool call as plain text: treat it as a real call (gate still checks it).
            reply.tool_calls = [recovered]
            messages.append(
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": recovered.name, "arguments": recovered.arguments}}
                    ],
                }
            )
        else:
            messages.append(reply.as_message())

        for call in reply.tool_calls:
            arguments = coerce_args(call.name, call.arguments)
            print(f"  [tool] {call.name}({arguments})")
            calls_made += 1
            if calls_made > MAX_TOOL_CALLS_PER_TURN:
                gate.audit.log("blocked_call_cap", tool=call.name, origin="llm")
                result = {
                    "status": "denied",
                    "reason": f"more than {MAX_TOOL_CALLS_PER_TURN} tool calls in one turn",
                }
            elif call.name not in exposed:
                # The model asked for something we never offered it.
                gate.audit.log(
                    "blocked_unexposed", tool=call.name, args=call.arguments, origin="llm"
                )
                result = {"status": "denied", "reason": f"tool '{call.name}' is not available"}
            else:
                result = gate.run_tool(
                    call.name,
                    arguments,
                    origin="llm",
                    confirm=cli_confirm,
                    ask_pin=cli_pin,
                    registry=REGISTRY,
                )
                if result.get("status") == "denied" and str(result.get("reason", "")).startswith(
                    "invalid arguments"
                ):
                    result["hint"] = (
                        "Your arguments were invalid. This is your mistake, not the user's. "
                        "Call the tool again with arguments that match this schema; omit optional "
                        "arguments you do not need."
                    )
                    result["schema"] = TOOLS[call.name]["parameters"]
            messages.append(
                {
                    "role": "tool",
                    "tool_name": call.name,
                    "content": wrap_untrusted(call.name, result),
                }
            )
    return "(stopped: too many tool steps in one turn)"


def format_incident_list(incidents: list[dict]) -> str:
    open_ones = [i for i in incidents if i["status"] != "closed"]
    if not open_ones:
        return "No open incidents."
    lines = []
    for inc in open_ones[:15]:
        info = summarize_incident(inc)
        lines.append(
            f"  {info['priority']}  {info['id']:<8} score {info['score']:>3}  [{info['status']}]  {info['title']}"
            f"  ({info['alert_count']} alert{'s' if info['alert_count'] != 1 else ''}, {info['last_alert']})"
        )
    return "\n".join(lines)


def format_incident_detail(inc: dict) -> str:
    d = incident_detail(inc)
    lines = [
        f"{d['id']}  {d['priority']} (score {d['score']})  {d['title']}  [{d['status']}]",
        f"  hosts: {', '.join(d['hosts'])}   stages: {' -> '.join(d['stages']) or '-'}   linked by: {d['linked_by']}",
        "  Why this priority:",
    ]
    lines += [f"    {why}" for why in d["why_this_priority"]]
    lines.append("  Timeline:")
    for t in d["timeline"]:
        lines.append(
            f"    {t['time']}  [{t['severity']}] {t['rule']} {t['mitre'] or ''}: {t['summary']}"
        )
    lines.append("  Suggested next steps:")
    lines += [f"    - {step}" for step in d["suggested_next_steps"]]
    return "\n".join(lines)


def _cmd_cloud(router: Router, argument: str) -> None:
    if argument == "off":
        router.disable_cloud()
        print("Cloud mode OFF. Everything stays on this machine.")
    elif argument == "on":
        if router.cloud is None:
            print(
                "Cloud model not configured: set GEMINI_API_KEY and GEMINI_MODEL in the .env file."
            )
            return
        print(CLOUD_NOTICE)
        if input('\nType "yes" to enable cloud mode: ').strip().lower() != "yes":
            print("Cancelled. Still fully local.")
            return
        ok, message = router.enable_cloud()
        print("Cloud mode ON (redacted)." if ok else f"Could not enable cloud mode: {message}")
    else:
        print("Usage: /cloud on   or   /cloud off")


def _cmd_model(router: Router) -> None:
    print(f"local : {router.local.model}")
    if router.cloud is None:
        print("cloud : not configured (set GEMINI_API_KEY and GEMINI_MODEL in .env)")
    else:
        state = "ON" if router.use_cloud else "off"
        print(
            f"cloud : {router.cloud.model or '(no model set)'}  [{state}]  calls this session: {router.cloud_calls}/{router.max_calls}"
        )
    print(f"last answer came from: {router.last_backend or 'nothing yet'}")


def _cmd_sent(router: Router) -> None:
    if not router.last_outbound:
        print("Nothing has been sent to the cloud in this session.")
        return
    for message in router.last_outbound:
        if message.get("role") == "system":
            continue
        text = json.dumps(
            {k: v for k, v in message.items() if not k.startswith("_")}, ensure_ascii=False
        )
        print(text[:1500] + (" ...[truncated]" if len(text) > 1500 else ""))


def main() -> int:
    load_env()
    for name in placeholder_keys():
        print(
            f"[warn] {name} in .env still contains placeholder text. Replace it with your real key."
        )
    local = OllamaProvider()
    ok, message = local.health()
    if not ok:
        print(f"Problem: {message}")
        return 1

    gate = PolicyGate(describers=DESCRIBERS)
    cloud = GeminiProvider() if os.getenv("GEMINI_API_KEY") else None
    router = Router(
        local,
        cloud,
        Redactor.from_environment(),
        audit=gate.audit,
        min_interval=float(os.getenv("FLUXO_CLOUD_MIN_INTERVAL", "3")),
        max_calls=int(os.getenv("FLUXO_CLOUD_MAX_CALLS", "100")),
    )
    tools = [t for t in to_ollama() if t["function"]["name"] in REGISTRY]
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    print(f"Fluxo ready (local model: {local.model}). Type /help for commands.")
    while True:
        try:
            user = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user:
            continue
        if user in ("/quit", "/exit"):
            break
        if user == "/help":
            print(HELP)
            continue
        if user == "/tools":
            print("Available tools:", ", ".join(sorted(REGISTRY)))
            continue
        if user == "/audit":
            print("Audit log intact:", gate.audit.verify())
            continue
        if user.startswith("/cloud"):
            _cmd_cloud(router, user[len("/cloud") :].strip().lower())
            continue
        if user == "/model":
            _cmd_model(router)
            continue
        if user.startswith("/redact"):
            sample = user[len("/redact") :].strip()
            print(router.redactor.redact(sample) if sample else "Usage: /redact <text to preview>")
            continue
        if user == "/sent":
            _cmd_sent(router)
            continue
        if user == "/incidents":
            print(format_incident_list(current_incidents()))
            continue
        if user.startswith("/incident "):
            wanted = user.split(None, 1)[1].strip().upper().removeprefix("INC-")
            match = next((i for i in current_incidents() if str(i["key"]) == wanted), None)
            print(
                format_incident_detail(match)
                if match
                else "No incident with that number in the last 7 days."
            )
            continue
        if user.startswith("/report"):
            wanted = user[len("/report") :].strip().upper().removeprefix("INC-")
            match = next((i for i in current_incidents() if str(i["key"]) == wanted), None)
            if not match:
                print("Usage: /report <incident number>   (see /incidents)")
                continue
            detail = incident_detail(match)
            print("Writing the report (the first answer can take a minute)...")
            result = generate_report(router, detail)
            save_report(
                match["key"],
                result,
                backend=router.last_backend or "local",
                model=getattr(router.local, "model", ""),
            )
            print(render_report(result, detail, gate.tiers))
            continue
        if user == "/actions":
            rows = get_actions(limit=15)
            if not rows:
                print("No response actions have been taken yet.")
            for row in rows:
                print(f"  #{row['id']} [{row['status']}] {row['action']}: {row['target']}")
            continue
        if user == "/quota":
            u = usage()
            print(
                f"AbuseIPDB today: {u['abuseipdb_today']} lookups (free plan: 1000/day)\n"
                f"VirusTotal today: {u['virustotal_today']} lookups (free plan: 500/day), "
                f"{u['virustotal_last_minute']} in the last minute (limit 4)"
            )
            continue

        messages.append({"role": "user", "content": user})
        answer = run_turn(router, gate, messages, tools)
        tag = f" ({router.last_backend})" if router.last_backend else ""
        print(f"\nfluxo{tag}> {answer}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
