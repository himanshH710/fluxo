"""Fluxo command-line assistant.

Run from the project root:  python -m interface.cli
"""

import getpass
from pathlib import Path

from brain.coerce import coerce_args
from brain.providers.ollama import OllamaProvider
from brain.tools_schema import TOOLS, to_ollama
from brain.untrusted import wrap_untrusted
from policy.gate import PolicyGate
from tools.registry import REGISTRY

MAX_STEPS = 5
SYSTEM_PROMPT = (Path(__file__).resolve().parent.parent / "brain" / "prompts" / "system.txt").read_text(
    encoding="utf-8"
)


def cli_confirm(description: str) -> bool:
    answer = input(f"\n[CONFIRM] Fluxo wants to run: {description}\nAllow? (y/N): ")
    return answer.strip().lower() == "y"


def cli_pin() -> str:
    return getpass.getpass("[PIN] Enter your PIN: ")


def run_turn(provider, gate, messages: list[dict], tools: list[dict]) -> str:
    """One user turn: let the model call tools (through the gate) until it answers."""
    exposed = {t["function"]["name"] for t in tools}
    for _ in range(MAX_STEPS):
        try:
            reply = provider.chat(messages, tools)
        except RuntimeError as e:
            return f"(model error) {e}"
        messages.append(reply.as_message())
        if not reply.tool_calls:
            return reply.text or "(the model returned no answer)"

        for call in reply.tool_calls:
            arguments = coerce_args(call.name, call.arguments)
            print(f"  [tool] {call.name}({arguments})")
            if call.name not in exposed:
                # The model asked for something we never offered it.
                gate.audit.log("blocked_unexposed", tool=call.name, args=call.arguments, origin="llm")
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
                {"role": "tool", "tool_name": call.name, "content": wrap_untrusted(call.name, result)}
            )
    return "(stopped: too many tool steps in one turn)"


def main() -> int:
    provider = OllamaProvider()
    ok, message = provider.health()
    if not ok:
        print(f"Problem: {message}")
        return 1

    gate = PolicyGate()
    tools = [t for t in to_ollama() if t["function"]["name"] in REGISTRY]
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    print(f"Fluxo ready (model: {provider.model}). Commands: /tools  /audit  /quit")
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
        if user == "/tools":
            print("Available tools:", ", ".join(sorted(REGISTRY)))
            continue
        if user == "/audit":
            print("Audit log intact:", gate.audit.verify())
            continue

        messages.append({"role": "user", "content": user})
        print(f"\nfluxo> {run_turn(provider, gate, messages, tools)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
