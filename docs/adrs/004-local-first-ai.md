# ADR-004: Local-First AI with Optional Cloud (Gemini)

## Status
Accepted

## Context
Fluxo uses AI for incident triage and reports. Sending raw telemetry (file paths, usernames, IPs, secrets) to a cloud LLM is a privacy risk. We needed a design where sensitive data never has to leave the machine, but cloud models are available for harder reasoning.

## Decision
Design a local-first AI architecture:
- **Local model (default):** Ollama running Llama 3.x locally. Nothing leaves the machine. Used for all detection triage and incident reports by default.
- **Cloud model (opt-in):** Gemini via Google AI Studio API. Only used when the user explicitly enables `/cloud on`.
- **Redactor:** Before anything goes to the cloud, IPs, usernames, computer names, emails, secrets, MAC addresses, and file paths are replaced with placeholders (FLX_IP_1, FLX_USER_1, etc.). Replies are translated back locally.
- **Router:** Local model is the default. Cloud mode is opt-in per session, with a 3-second minimum gap between calls, a cap of 100 calls per session, and automatic fallback to local on any error.
- **Validation:** All cloud and local AI reports are validated before display — evidence must cite real alert IDs, no invented facts, suggested actions use known tools on targets in the incident.

## Consequences
- Sensitive data never leaves the machine unless the user explicitly opts in
- Cloud mode is clearly marked ("fluxo (cloud)>") and requires explicit consent each session
- `/sent` shows exactly what was sent to the cloud (redacted)
- Free-tier privacy limits are respected — only redacted placeholders are sent
- The model proposes actions but never executes them; the policy gate controls all execution

## Related
- `brain/router.py` — local vs cloud routing
- `brain/redactor.py` — redaction before cloud use
- `brain/providers/ollama.py` — local model provider
- `brain/providers/gemini.py` — cloud model provider
- `interface/cli.py` — CLI with /cloud on/off commands
- `docs/threat_model.md` — threat model T3 (privacy leak to cloud)
