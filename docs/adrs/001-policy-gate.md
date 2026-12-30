# ADR-001: Policy Gate for AI Tool Use

## Status
Accepted

## Context
Fluxo uses an LLM to propose actions (block IP, quarantine file, kill process, etc.). The LLM must not have direct access to the system — it should only propose tool calls, and a deterministic gate must validate every call before execution.

## Decision
Implement a `PolicyGate` that sits between the LLM and all tools:
- **Allowlist:** Only tools in `policy/allowlist.yaml` are available to the model
- **Schema validation:** Every tool's arguments are validated against a strict JSON schema (extra arguments rejected)
- **Per-tool safety checks:** Private IPs refused, public DNS refused, quarantine confined to watched folder, protected PIDs refused
- **Tier system:** read (auto), reversible (confirm), disruptive (confirm + PIN)
- **Human confirmation:** Confirmation text is built from validated arguments, never from model output
- **PIN lockout:** 3 wrong PIN attempts lock disruptive actions for 60 seconds
- **Audit trail:** Every request, denial, and execution is written to a hash-chained audit log

## Consequences
- The AI can never run arbitrary shell commands or delete files
- Every action is logged and auditable
- The gate refuses to start if the tool schema and allowlist disagree (fail-closed)
- PIN entry provides a second factor for disruptive actions

## Related
- `policy/gate.py` — gate implementation
- `policy/allowlist.yaml` — tool tier definitions
- `brain/tools_schema.py` — tool argument schemas
- `tests/test_gate.py` — gate unit tests
- `docs/threat_model.md` — threat model T1-T7
