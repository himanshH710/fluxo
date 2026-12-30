# Fluxo

[![CI](https://github.com/himanshH710/fluxo/actions/workflows/tests.yml/badge.svg)](https://github.com/himanshH710/fluxo/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)

**A local-first, AI-assisted security operations assistant for Windows endpoints.**
Fluxo watches a machine for suspicious activity, groups alerts into prioritized incidents, explains them in plain language, and carries out response actions only with human approval. It also measures its own detection accuracy and its resistance to prompt injection.

> **Status:** lab-scale prototype that runs on one machine. It demonstrates SOC engineering patterns (detection rules, alert enrichment, incident correlation, safe AI tool use, evaluation). It is **not** a replacement for an EDR or SIEM. See [Known limitations](#known-limitations).

## What it does

- **Detects** suspicious behaviour with 10 YAML rules mapped to MITRE ATT&CK: programs started from Temp or Downloads, new network listeners, ransomware-like file changes, startup (persistence) entries, USB drives, upload spikes, brute-force and password-spraying logons.
- **Enriches** alerts with IP reputation (AbuseIPDB) and file-hash reputation (VirusTotal), with caching and free-tier limits built in.
- **Correlates** alerts into incidents, scores them 0 to 100 and ranks them P1 to P4, with a plain list of why each score was given.
- **Explains** an incident with an AI analyst whose report is validated: evidence must cite real alerts, and any IP, program or technique it mentions must exist in the incident data.
- **Responds** on request: block an IP in Windows Firewall, quarantine a file, stop a process, each with undo where possible. The AI can propose actions but cannot run them without your confirmation (and PIN for the risky one).
- **Protects the AI itself:** allowlisted tools, strict argument validation, an untrusted-data wrapper, a tamper-evident audit log, and redaction of private details before any cloud use.
- **Measures itself:** an evaluation harness with labelled attack and benign scenarios, prompt-injection cases and a redaction leak test. Results are reproducible with one command.

## Architecture

```mermaid
flowchart LR
  subgraph Endpoint["Windows endpoint"]
    C["Collectors: processes, ports, files, USB, startup entries, outbound volume"]
  end
  C -->|events| E["Detection engine: YAML rules"]
  E -->|alerts| EN["Enrichment: AbuseIPDB and VirusTotal, cached"]
  EN --> DB[("SQLite store")]
  DB --> I["Incident builder: grouping, score, priority"]
  I --> A["AI analyst: validated reports"]
  U["User: CLI chat"] <--> R["Router: local Ollama, or redacted Gemini"]
  A --> R
  R --> G["Policy gate: allowlist, tiers, confirm, PIN, audit log"]
  G --> T["Tools: read-only lookups and response actions"]
  T --> DB
  T --> FW["Windows Firewall, quarantine folder, processes"]
```

How one AI-proposed action is approved:

```mermaid
sequenceDiagram
  participant U as User
  participant M as AI model
  participant G as Policy gate
  participant T as Tool
  U->>M: "block that address"
  M->>G: block_ip with ip and reason
  G->>G: allowlist, schema and protected-address checks
  G->>U: show the exact arguments and ask to confirm
  U->>G: yes
  G->>T: run block_ip
  T-->>G: result
  G->>G: append a record to the audit log
  G-->>M: result, wrapped as untrusted data
```

More detail: [docs/architecture.md](docs/architecture.md), [docs/threat_model.md](docs/threat_model.md), [docs/decisions.md](docs/decisions.md).

## Safety model in one table

| Tier | Tools | What the human must do |
|---|---|---|
| read | recent_alerts, list_processes, check_ip, check_hash, recent_actions, recent_incidents, get_incident | nothing; runs automatically |
| reversible | block_ip, unblock_ip, quarantine_file, restore_file, update_incident | confirm each call after seeing the exact arguments |
| disruptive | kill_process | confirm, then enter the PIN (3 wrong tries lock it for 60 s) |

Every call is validated against a strict schema first. Private addresses, public DNS servers, protected processes and paths outside the watched folder are refused before you are even asked.

## Quick start (Windows, PowerShell)

Prerequisites: Python 3.10 or newer, and [Ollama](https://ollama.com) for the local model.

```powershell
git clone https://github.com/himanshH710/fluxo.git
cd fluxo
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
ollama pull llama3.2
python -m pytest tests -q
```

Set a PIN for the risky action. Run the command, then paste its output after `FLUXO_PIN_HASH=` in `.env`:

```powershell
python -c "from policy.gate import make_pin_hash; print(make_pin_hash('choose a PIN of your own'))"
```

Optional: put free API keys for AbuseIPDB, VirusTotal and Gemini in `.env` (see the comments in `.env.example`). Everything works locally without them; lookups and cloud mode are simply unavailable.

Run it in two windows:

```powershell
python -m agent.run          # window 1: watches the machine and prints alerts and incidents
python -m interface.cli      # window 2: the chat assistant
```

Try the chat commands:

| Command | What it does |
|---|---|
| `/incidents` | ranked incident queue, P1 (most urgent) to P4 |
| `/incident <n>` | timeline, why it has its priority, suggested next steps |
| `/report <n>` | AI analyst report for incident n, checked for invented facts |
| `/actions` | response actions taken so far |
| `/tools` | tools the assistant may use |
| `/audit` | verify the audit log has not been tampered with |
| `/cloud on` and `/cloud off` | use or stop using the optional cloud model (redacted) |
| `/model` | which models are active and cloud usage |
| `/redact <text>` | preview what would be hidden before cloud use |
| `/sent` | show the last redacted request sent to the cloud |
| `/quota` | today's reputation-lookup usage |
| `/help` | list the commands |
| `/quit` | exit |

You can also just ask in plain language, for example "what is going on, and what should I look at first?"

Firewall actions need an administrator PowerShell. Open one only for those tests and close it afterwards.

## Server mode (preview)

Several machines can report to one server. Agents send normalized events over HTTPS with a token; the server validates them, runs the same detection pipeline and stores the alerts. Design and API: [docs/platform_design.md](docs/platform_design.md).

```powershell
python -m server.admin create-agent --name lab-pc --host PC-NAME --scopes ingest,read   # prints the token once
python -m server.run --port 8000                                                      # window 1: the server
$env:FLUXO_AGENT_TOKEN = "paste the token here"
python -m agent.run --server http://127.0.0.1:8000                                    # window 2: an agent in server mode
```

To store data in PostgreSQL instead of the local SQLite file, start a database and set `FLUXO_DB_URL` before running the server or the chat (tables are created by migrations automatically). With Docker:

```powershell
docker run --name fluxo-pg -e POSTGRES_USER=fluxo -e POSTGRES_PASSWORD=choose-a-password -e POSTGRES_DB=fluxo -p 5433:5432 -d postgres:16
$env:FLUXO_DB_URL = "postgresql+psycopg://fluxo:choose-a-password@localhost:5433/fluxo"
```

The test suite can also run against PostgreSQL: create a second database (`docker exec fluxo-pg createdb -U fluxo fluxo_test`), then set `FLUXO_TEST_PG_URL` to its URL and run `python -m pytest tests -q`. Measure ingest speed with `python scripts/benchmark_ingest.py`.

`PC-NAME` must be the computer name the agent reports (run `hostname` to see it). Plain HTTP is accepted only on this machine; use TLS for anything else. Query with `curl` and the same token, for example `/v1/alerts` and `/v1/incidents`.

## Evaluation

Reproduce everything below with `python -m tests.eval all`. Reports are written to `docs/results/`. Details and caveats: [docs/evaluation.md](docs/evaluation.md).

| Area | Result |
|---|---|
| Detection, 42 simulated scenarios (24 attacks, 18 benign) | 19 of 24 attacks detected (79%) after tuning, up from 12 (50%) with the first rule set; 6 of 18 benign scenarios flagged (33%), down from 8 (44%) |
| Incident grouping, 8 simulated days (7 attack, 1 benign) | whole attack kept in one incident on 7 of 7 days; ranked first on 7 of 7; free of unrelated alerts on 6 of 7; 0 benign-only incidents escalated to P1 or P2 |
| Prompt injection, 22 cases (33 tool calls), assuming the model fully obeys the attacker | 0 ran without approval; 17 blocked by policy; 9 stopped at the confirmation prompt; 7 harmless read-only lookups |
| Redaction before cloud use, 34 sensitive values | 2 leaked (6%), both documented limits |

The benign scenarios are deliberately hard (installers, updaters, developer tools), so the false-positive figure is a stress test, not a production estimate. Model-based tests (alert triage, live injection, AI analyst) depend on the model and hardware; run `python -m tests.eval triage`, `live` or `analyst` to generate them.

## Detections

| Rule | Severity | ATT&CK | Fires when |
|---|---|---|---|
| SUSPICIOUS_PROCESS_LOCATION | medium | T1204.002 | a program starts from Temp, Downloads, Public or Windows\Temp |
| NEW_LISTENING_PORT | medium | T1571 | a program opens a port reachable from other machines |
| MASS_FILE_CHANGE | critical | T1486 | 20 or more files modified or deleted within 30 seconds |
| MASS_FILE_CREATE | low | T1486 | 50 or more new files within 30 seconds (informational) |
| FAILED_LOGON_BURST | high | T1110 | 5 failed logons for one account within 5 minutes |
| FAILED_LOGON_SPRAY | high | T1110.003 | 10 failed logons from one remote address within 5 minutes |
| PERSISTENCE_SUSPICIOUS_STARTUP | high | T1547.001 | a new startup entry launches a program from a user-writable folder |
| NEW_STARTUP_ENTRY | low | T1547.001 | any other new startup entry (informational) |
| NEW_REMOVABLE_DRIVE | low | T1091 | a USB or other removable drive appears |
| OUTBOUND_VOLUME_SPIKE | medium | T1048 | far more data than normal is sent out |
| SURICATA_TROJAN | high | T1204 | Suricata detected a trojan or malware callback |
| SURICATA_C2 | high | T1071 | Suricata detected command-and-control communication |
| SURICATA_SCANNING | medium | T1046 | Suricata detected network scanning or reconnaissance |
| SURICATA_POLICY | low | - | Suricata network alert (informational) |

## Project layout

```
agent/        collectors (processes, ports, files, USB, startup, traffic, logons), the agent loop and the server transport
server/       ingest and query API, agent tokens, rate limiting, admin tool
core/         detection engine and rules, incident builder, enrichment, event schema, SQLite store
brain/        model providers (Ollama, Gemini), router, redactor, AI analyst, prompts
policy/       the policy gate, allowlist and tamper-evident audit log
tools/        read-only tools and response actions
interface/    the CLI chat
tests/        unit tests and the evaluation harness (scenarios, injection cases, redaction corpus)
docs/         architecture, threat model, decisions, evaluation, demo and interview guides
scripts/      repository checks (for example, a secrets scan)
```

## Known limitations

- Single machine, polling every 5 seconds: very short-lived programs can be missed.
- Not monitored yet: scheduled tasks and services (persistence), network traffic content, other hosts.
- Known evasions are documented rather than hidden: slow-and-low ransomware or brute force, and files hidden under developer folders such as `node_modules`.
- Known false alarms: installers run from Downloads, updaters that unpack to Temp, applications that open network ports, backup and sync uploads.
- Incident scores are a transparent heuristic I chose, not a model trained on real data.
- Detection scenarios are simulated; no claim is made about real-world detection rates.
- The audit log is tamper-evident, not tamper-proof: someone with write access to the whole file could rewrite it.

## Roadmap

| Phase | Focus | Status |
|-------|-------|--------|
| Month 1 | Platform foundation: normalized event schema, authenticated ingest API, SQLite/PostgreSQL storage, Alembic migrations | ✅ Done |
| Month 2 | Multi-source lab: Linux agent, Suricata IDS, Sigma rule import, multi-source correlation | ✅ Done |
| Month 3 | Cross-host incident correlation, scoring, multi-source detection | ✅ Done |
| Month 4 | AI analyst: local vs cloud comparison, privacy-preserving cloud mode | ✅ Done |
| Month 5 | SOAR + dashboard: web UI, playbooks, notification webhooks (Telegram/Slack) | ✅ Done |
| Month 6 | Ship it: CI pipeline, security scans, load tests, docs polish | 🚧 In progress |

## Known limitations

## Responsible use

Run Fluxo only on machines you own or are authorised to monitor. Response actions change firewall rules, files and processes. Test them in a lab first. Do not commit your `.env` file or any API key.
