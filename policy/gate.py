"""Policy gate: the only path from the LLM to a real action.

The LLM proposes a tool call. This module decides whether it runs:
  1. tool must be on the allowlist
  2. arguments must match the schema exactly
  3. extra safety checks per tool (protected IPs, allowed folders, ...)
  4. the tier decides what the human must do (nothing / confirm / confirm + PIN)
  5. everything is written to the audit log

Confirmation and PIN prompts come from callbacks supplied by the interface
(CLI / voice / web). The LLM never supplies, sees, or answers them.
"""

import hashlib
import hmac
import ipaddress
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import ValidationError, validate

from brain.tools_schema import TOOLS
from policy.audit import AuditLog

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICY_FILE = Path(__file__).with_name("allowlist.yaml")

# What each tier demands from the human. Defined in code on purpose:
# editing allowlist.yaml cannot make a tier weaker.
TIER_RULES = {
    "read": {"confirm": False, "pin": False},
    "reversible": {"confirm": True, "pin": False},
    "disruptive": {"confirm": True, "pin": True},
}

# Public resolvers: blocking one by mistake would break internet access.
DEFAULT_PROTECTED_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}

MAX_PIN_FAILURES = 3
LOCKOUT_SECONDS = 60


# ---------------------------------------------------------------- PIN helpers
def make_pin_hash(pin: str) -> str:
    """Generate a value for the FLUXO_PIN_HASH environment variable."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


def _check_pin(pin: str) -> bool:
    stored = os.getenv("FLUXO_PIN_HASH", "")
    if "$" not in stored:
        return False
    salt_hex, digest_hex = stored.split("$", 1)
    try:
        digest = hashlib.scrypt(pin.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except ValueError:
        return False


# ------------------------------------------------------------------ decisions
@dataclass
class Decision:
    allowed: bool
    tier: str | None = None
    needs_confirm: bool = False
    needs_pin: bool = False
    reason: str = ""


def _load_policy() -> dict:
    raw = yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))
    tiers = raw["tools"]
    if set(tiers) != set(TOOLS):
        raise RuntimeError(
            f"allowlist.yaml and tools_schema.py are out of sync: {sorted(set(tiers) ^ set(TOOLS))}"
        )
    unknown = {t for t in tiers.values() if t not in TIER_RULES}
    if unknown:
        raise RuntimeError(f"Unknown tier(s) in allowlist.yaml: {unknown}")
    return raw


def load_quarantine_roots(policy: dict | None = None) -> list[Path]:
    """Folders quarantine_file / restore_file may touch (from allowlist.yaml)."""
    raw = policy if policy is not None else yaml.safe_load(POLICY_FILE.read_text(encoding="utf-8"))
    return [(PROJECT_ROOT / p).resolve() for p in raw.get("quarantine_roots", [])]


def _describe(tool: str, args: dict) -> str:
    """Confirmation text built from validated args, never from LLM prose."""
    shown = ", ".join(f"{k}={str(v)[:80]!r}" for k, v in args.items())
    return f"{tool}({shown})"


class PolicyGate:
    def __init__(self, audit: AuditLog | None = None, describers: dict | None = None):
        self.policy = _load_policy()
        self.tiers: dict[str, str] = self.policy["tools"]
        self.quarantine_roots = load_quarantine_roots(self.policy)
        self.audit = audit or AuditLog()
        self.describers = (
            describers or {}
        )  # tool -> function(**args) -> extra text for the confirm prompt
        self._pin_failures = 0
        self._locked_until = 0.0

    # ---- step 1-4: decide -------------------------------------------------
    def evaluate(self, tool: str, args: dict[str, Any]) -> Decision:
        if tool not in self.tiers:
            return Decision(False, reason=f"tool '{tool}' is not on the allowlist")

        try:
            validate(instance=args, schema=TOOLS[tool]["parameters"])
        except ValidationError as e:
            return Decision(False, reason=f"invalid arguments: {e.message}")

        problem = self._extra_checks(tool, args)
        if problem:
            return Decision(False, tier=self.tiers[tool], reason=problem)

        tier = self.tiers[tool]
        rules = TIER_RULES[tier]
        return Decision(
            True,
            tier=tier,
            needs_confirm=rules["confirm"],
            needs_pin=rules["pin"],
            reason="ok",
        )

    def _extra_checks(self, tool: str, args: dict) -> str | None:
        if tool == "block_ip":
            try:
                ip = ipaddress.ip_address(args["ip"])
            except ValueError:
                return "not a valid IP address"
            if not ip.is_global:
                return "refusing to block a private, loopback or reserved address"
            protected = DEFAULT_PROTECTED_IPS | {
                x.strip() for x in os.getenv("FLUXO_PROTECTED_IPS", "").split(",") if x.strip()
            }
            if str(ip) in protected:
                return "that IP is on the protected list"

        elif tool == "unblock_ip":
            try:
                ipaddress.ip_address(args["ip"])
            except ValueError:
                return "not a valid IP address"

        elif tool == "quarantine_file":
            target = (PROJECT_ROOT / args["path"]).resolve()
            if not any(target.is_relative_to(root) for root in self.quarantine_roots):
                return "path is outside the allowed quarantine folders"

        elif tool == "kill_process":
            if args["pid"] in (0, 4, os.getpid()):
                return "refusing to kill a protected or Fluxo's own process"

        return None

    # ---- step 5: run ------------------------------------------------------
    def run_tool(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        origin: str,
        confirm: Callable[[str], bool],
        ask_pin: Callable[[], str],
        registry: dict[str, Callable[..., Any]],
    ) -> dict:
        """Evaluate, ask the human if needed, execute, and audit.

        origin: "llm" or "user" (who proposed the call)
        confirm / ask_pin: callbacks owned by the interface, not the LLM
        registry: tool name -> python function
        """
        decision = self.evaluate(tool, args)
        self.audit.log(
            "requested",
            tool=tool,
            args=args,
            origin=origin,
            allowed=decision.allowed,
            tier=decision.tier,
            reason=decision.reason,
        )
        if not decision.allowed:
            return {"status": "denied", "reason": decision.reason}

        if decision.needs_confirm and not confirm(self._confirmation_text(tool, args)):
            self.audit.log("declined", tool=tool, args=args)
            return {"status": "declined", "reason": "user declined"}

        if decision.needs_pin:
            pin_error = self._pin_step(ask_pin)
            if pin_error:
                self.audit.log("pin_failed", tool=tool, reason=pin_error)
                return {"status": "denied", "reason": pin_error}

        fn = registry.get(tool)
        if fn is None:
            self.audit.log("error", tool=tool, error="no implementation registered")
            return {"status": "error", "reason": "tool not implemented"}

        try:
            result = fn(**args)
        except Exception as e:  # noqa: BLE001 - report any tool failure
            self.audit.log("error", tool=tool, args=args, error=repr(e))
            return {"status": "error", "reason": str(e)}

        self.audit.log("executed", tool=tool, args=args)
        return {"status": "ok", "result": result}

    def _confirmation_text(self, tool: str, args: dict) -> str:
        text = _describe(tool, args)
        extra = self.describers.get(tool)
        if extra:
            try:
                note = "".join(c if c.isprintable() else "?" for c in str(extra(**args)))[:300]
                text += f"\n          {note}"
            except Exception:  # noqa: BLE001  # nosec B110 - intentional silent catch, describer must never block
                pass
        return text

    def _pin_step(self, ask_pin: Callable[[], str]) -> str | None:
        if not os.getenv("FLUXO_PIN_HASH"):
            return "no PIN configured; disruptive actions are disabled"
        if time.time() < self._locked_until:
            return "PIN entry is temporarily locked"
        if _check_pin(ask_pin()):
            self._pin_failures = 0
            return None
        self._pin_failures += 1
        if self._pin_failures >= MAX_PIN_FAILURES:
            self._locked_until = time.time() + LOCKOUT_SECONDS
            self._pin_failures = 0
        return "incorrect PIN"
