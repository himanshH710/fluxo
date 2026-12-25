# Security policy

Fluxo is a research and learning prototype, not a supported product. It can change firewall rules, files and processes on the machine it runs on, so please read [docs/threat_model.md](docs/threat_model.md) before using it anywhere that matters.

## Reporting a vulnerability

Please report problems privately instead of opening a public issue: on GitHub, use the repository's **Security** tab and choose **Report a vulnerability**. Include what you did, what you expected and what happened. Do not include real API keys or personal data.

## Scope

In scope: the policy gate, the redactor, the response tools, the audit log, handling of API keys and the PIN, and anything that lets collected data make the AI act without approval.

Out of scope: an attacker who already runs code as the same Windows user, and issues in third-party services (Ollama, Gemini, AbuseIPDB, VirusTotal).

## Safe use

- Run it only on machines you own or are allowed to monitor.
- Try response actions in a lab or virtual machine first.
- Keep `.env` out of version control. `python scripts/check_secrets.py` checks the tracked files for keys and for files that should not be committed.
- If a key ever appears in a chat, screenshot or commit, revoke it and create a new one.
