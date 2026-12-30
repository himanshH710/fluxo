# Architecture

Fluxo is a single-machine prototype built from small components with narrow jobs. The AI never touches the system directly: it can only ask a policy gate to run one of a fixed set of tools.

## Components

| Component | Where | Job |
|---|---|---|
| Collectors | `agent/collectors/`, `agent/fim.py` | Produce events: new processes, new listening ports, file changes in a watched folder, USB drives, startup entries, outbound volume, failed logons (optional, needs admin). Command lines, file contents and volume labels are never collected. |
| Agent transport | `agent/transport.py` | In server mode, spools events to disk and sends them in batches with backoff; refuses plain HTTP to other machines. |
| Event schema | `core/schema.py` | The normalized (ECS-aligned) wire format and its lossless conversion to the internal event dictionaries. |
| Server | `server/` | Authenticated ingest and query API, agent tokens, rate limits, admin CLI. See `docs/platform_design.md`. |
| Agent loop | `agent/run.py` | Polls collectors every 5 s, stores events, runs the rules, enriches and stores alerts, announces incidents. The first poll only records a baseline. |
| Detection engine | `core/detection/engine.py`, `core/detection/rules/*.yml` | Deterministic rules of two kinds: `match` (one event) and `threshold` (N events in a window, grouped by a field). Adds MITRE technique, attack stage and entities to each alert. |
| Enrichment | `core/enrich/` | AbuseIPDB for public IPs, VirusTotal for file hashes. Shared cache and call log enforce free-tier limits across processes. Only public IPs and SHA-256 hashes ever leave the machine. |
| Incident builder | `core/detection/incidents.py` | Groups alerts into incidents, scores and ranks them (see below). |
| Store | `core/store/db.py`, `core/store/schema.py`, `migrations/` | SQLAlchemy over SQLite (default) or PostgreSQL: events, alerts, incident status, AI reports, response journal, agents, enrichment cache. Versioned migrations (Alembic) for PostgreSQL. |
| Router | `brain/router.py` | Chooses the local model (default) or the optional cloud model, with rate limits, a call cap and automatic fallback to local. |
| Redactor | `brain/redactor.py` | Replaces IPs, user and computer names, e-mails, secrets, MAC addresses and file paths with placeholders before text leaves the machine, and restores them in replies. |
| AI analyst | `brain/analyst.py` | Produces an incident report as strict JSON and validates it (evidence ids, invented facts, action targets). Falls back to a template report. |
| Policy gate | `policy/gate.py`, `policy/allowlist.yaml` | The only path from the AI to an action. See below. |
| Audit log | `policy/audit.py` | Append-only JSON lines, each carrying the hash of the previous line. |
| Tools | `tools/query/`, `tools/response/` | The 13 tools the AI may request. |
| CLI | `interface/cli.py` | Chat loop and commands. |
| Evaluation | `tests/eval.py`, `tests/attack_sim/`, `tests/injection/`, `tests/redaction_corpus.py` | Scenarios with ground truth, injection cases, redaction corpus, model-based tests. |

## Server mode

With `--server`, the agent only collects and ships events. The server validates each event against the schema, checks it belongs to the agent's registered host, drops duplicates and runs the same `detect_and_store` pipeline used locally. A test posts every evaluation scenario through the API and checks the alerts are identical to the local result. Full design: [platform_design.md](platform_design.md).

## Data flow

1. **Collect.** Collectors turn OS state into events such as `process_start` or `file_modified`.
2. **Detect.** The engine applies rules. A rule can require several events inside a time window. Cooldowns stop repeats.
3. **Enrich.** Alerts that carry an IP or a file get a reputation lookup, cached for 24 hours.
4. **Correlate.** Alerts become incidents. Two alerts are linked strongly when they share a program, remote IP or account within 24 hours — across hosts too, which surfaces lateral movement. Weak links join alerts on the same host within 2 minutes. Alerts with no attack stage (low-severity notes) are never linked by time alone.
5. **Score.** Points for the worst severity (low 10, medium 30, high 55, critical 80), plus 3 per extra attack stage, plus 12 (or 18 for three or more stages) when an entity-linked chain follows attack order, plus 2 per extra alert up to 10, plus 10 for a bad reputation result. Cross-host correlation bonuses: +5 per entity shared across hosts (lateral movement), +5 for two monitoring sources corroborating, +10 for three or more. A very bad reputation raises the base to high, and a known-clean file lowers a single-stage incident by 10. The list of contributions is shown with every incident. Priority: P1 at 80 or more, P2 at 55, P3 at 30, otherwise P4.
6. **Explain.** `/report` sends the incident (as untrusted data) to the model and validates the answer.
7. **Act.** The user asks for an action. The model proposes a tool call; the gate validates it, shows the exact arguments, asks for confirmation (and a PIN for the risky tier), runs it and writes the audit record.

## The policy gate

Every tool call passes these steps in order:

1. Is the tool on the allowlist? Is it even exposed to the model?
2. Do the arguments match the JSON schema exactly (types, ranges, no extra fields)?
3. Tool-specific checks: public IPs only and not on the protected list (public DNS servers plus anything in `FLUXO_PROTECTED_IPS`); paths must stay inside the watched folder after resolving; protected process IDs.
4. Tier rules: `read` runs; `reversible` asks for confirmation; `disruptive` asks for confirmation and the PIN. Tier rules live in code, so editing the allowlist cannot weaken them.
5. Execution, then a hash-chained audit record. Tool results go back to the model wrapped as untrusted data.

Additional guards in the chat loop: at most 6 tool calls per user turn, and a tool call written as plain text is honoured only when the whole reply is one JSON object naming an exposed tool.

## Data model (SQLite or PostgreSQL)

| Table | Holds |
|---|---|
| events | raw collector events (kept 7 days) |
| alerts | rule id, severity, MITRE technique, attack stage, entities, summary, enrichment |
| incident_state | open, investigating or closed, per incident |
| incident_reports | the latest AI report per incident (with backend and model) |
| response_actions | journal of blocks, quarantines, stopped processes, with undo status |
| agents | server mode: agent id, bound host, scopes, hashed token, last seen, revoked flag |
| enrich_cache, enrich_calls | cached lookups and the call log used for rate limits |

The schema is defined once in `core/store/schema.py`. PostgreSQL databases are created by versioned migrations (`python -m core.store.migrate upgrade`, also run automatically on start); a test checks that the migrations produce exactly the schema the code expects. Old SQLite files from earlier versions are upgraded in place and keep their data.

## Trust boundaries

```mermaid
flowchart TB
  subgraph Untrusted["Untrusted input"]
    D["Anything collected: file names, process names, alert text, reputation data"]
    MO["Model output"]
  end
  subgraph Trusted["Trusted code on the machine"]
    W["Untrusted-data wrapper"]
    V["Validators: schema, grounding, policy gate"]
    H["Human confirmation and PIN"]
    X["Tool execution"]
  end
  D --> W --> MO --> V --> H --> X
  X -->|result, wrapped again| W
  subgraph External["Leaves the machine only if enabled"]
    CL["Gemini (redacted text)"]
    AB["AbuseIPDB: public IPs"]
    VT["VirusTotal: SHA-256 hashes"]
  end
```

## Configuration

Set in `.env` (never committed):

| Variable | Purpose |
|---|---|
| `OLLAMA_HOST`, `OLLAMA_MODEL` | local model endpoint and name |
| `GEMINI_API_KEY`, `GEMINI_MODEL` | optional cloud model |
| `FLUXO_REDACT_PATHS`, `FLUXO_KEEP_PUBLIC_IPS`, `FLUXO_REDACT_EXTRA` | redaction behaviour |
| `FLUXO_CLOUD_MIN_INTERVAL`, `FLUXO_CLOUD_MAX_CALLS` | cloud rate limit and per-session cap |
| `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY` | reputation lookups |
| `ENRICH_AUTO`, `ENRICH_ABUSEIPDB_DAILY_CAP`, `ENRICH_VIRUSTOTAL_DAILY_CAP` | automatic enrichment and daily caps |
| `FLUXO_PIN_HASH` | scrypt hash of the PIN for the disruptive tier |
| `FLUXO_PROTECTED_IPS` | extra addresses that can never be blocked |
| `FLUXO_EXFIL_MIN_MB`, `FLUXO_INCIDENT_GAP_SECONDS`, `FLUXO_DB` | traffic spike floor, incident time gap, SQLite database path |
| `FLUXO_DB_URL` | use PostgreSQL (or another database URL) instead of the SQLite file |
| `FLUXO_SCHEMA_MODE` | `migrate` (Alembic migrations, default for PostgreSQL) or `create_all` (default for SQLite) |
| `FLUXO_TEST_PG_URL` | tests only: run the whole suite against this PostgreSQL database |
| `FLUXO_AGENT_TOKEN` | the agent's token in server mode (or use `--token-file`) |
| `FLUXO_SERVER_AUDIT`, `FLUXO_SERVER_ENRICH` | server audit log path; set to 1 to enrich alerts on the server |

## Detection rules

| Rule | Severity | Attack stage |
|---|---|---|
| SUSPICIOUS_PROCESS_LOCATION | medium | execution |
| NEW_LISTENING_PORT | medium | command-and-control |
| MASS_FILE_CHANGE | critical | impact |
| MASS_FILE_CREATE | low | none (informational) |
| FAILED_LOGON_BURST | high | credential-access |
| FAILED_LOGON_SPRAY | high | credential-access |
| PERSISTENCE_SUSPICIOUS_STARTUP | high | persistence |
| NEW_STARTUP_ENTRY | low | persistence |
| NEW_REMOVABLE_DRIVE | low | initial-access |
| OUTBOUND_VOLUME_SPIKE | medium | exfiltration |
| SURICATA_TROJAN | high | execution |
| SURICATA_C2 | high | command-and-control |
| SURICATA_SCANNING | medium | initial-access |
| SURICATA_POLICY | low | none (informational) |

## Tools

| Tool | Tier | Purpose |
|---|---|---|
| recent_alerts | read | recent alerts with reputation data |
| list_processes | read | running processes by name |
| check_ip | read | AbuseIPDB reputation of a public IP |
| check_hash | read | VirusTotal reputation of a SHA-256 hash |
| recent_actions | read | the response journal |
| recent_incidents | read | the ranked incident queue |
| get_incident | read | one incident's timeline, score reasons and next steps |
| block_ip | reversible | block a public IP in Windows Firewall, both directions |
| unblock_ip | reversible | remove that block |
| quarantine_file | reversible | move a file from the watched folder into quarantine, renamed so it cannot run |
| restore_file | reversible | put a quarantined file back, never overwriting |
| update_incident | reversible | set an incident to open, investigating or closed |
| kill_process | disruptive | ask a process to stop; never force-kills; protected names refused |

## Extending it

- **New rule:** add a YAML file in `core/detection/rules/`, then add attack and benign scenarios in `tests/attack_sim/scenarios.py`. The tests fail until every miss and false alarm is documented.
- **New collector:** a class with `poll()` returning event dictionaries; the first poll should only record a baseline. Register it in `agent/run.py`.
- **New tool:** add its schema to `brain/tools_schema.py`, its tier to `policy/allowlist.yaml`, the function to `tools/registry.py`, and injection cases to `tests/injection/cases.py`. The gate refuses to start if the schema and the allowlist disagree.
