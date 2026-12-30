# Interview guide

How to talk about Fluxo honestly and with depth. Everything below is true of the code in this repository. Re-run `python -m tests.eval all` before an interview so the numbers you quote are current.

## The pitch

**30 seconds.** "Fluxo is a local-first, AI-assisted SOC assistant for Windows endpoints. Rules detect suspicious behaviour, alerts are grouped into scored incidents, and a local model explains them. The AI can propose response actions but cannot run them: a policy gate validates every call and a human approves. I also built an evaluation harness, so I can say how well it detects attacks and how it holds up against prompt injection."

**2 minutes.** Add: the problem (alert overload: which alerts matter, what happened, what to do), the design choice (rules detect, AI explains, gate controls), one measured result (injection: 22 cases, 0 ran without approval), and one honest limitation (lab scale, simulated scenarios).

## Numbers worth knowing

| Fact | Value |
|---|---|
| Detection rules | 14, mapped to MITRE ATT&CK |
| Detection scenarios | 42 (24 attack, 18 benign), recall 50% to 79% after tuning, benign flagged 44% to 33% |
| Incident ranking | 8 simulated days (7 attack, 1 benign): ranked first 7 of 7, 0 benign escalations |
| Injection cases | 22 (33 tool calls): 0 ran without approval; 17 blocked, 9 reached the human, 7 read-only |
| Redaction | 2 of 34 sensitive values leaked, both documented |
| Tools | 13, in three tiers |
| AI analyst comparison | Local (Ollama) vs cloud (Gemini): accuracy, privacy leakage, latency, cost on same incidents |

## Questions you should expect

**Why build this when SIEMs and EDRs exist?**
It is not meant to replace them. It is a working model of the layer AI-SOC products add on top: correlation, triage, explanation and gated response. Building it taught me where each part fails.

**Why rules for detection and an LLM only for explanation?**
Rules are deterministic, testable and cannot be talked out of firing. A model can be steered by attacker-controlled text. So the model is never the thing that decides whether an alert exists, and the gate does not depend on the model behaving.

**How do you defend against prompt injection?**
In layers, because no single one is enough: collected text is wrapped as untrusted data with tags escaped; the model can only name tools from a closed list; the gate validates arguments against a strict schema and refuses protected targets before any prompt; reversible actions need confirmation showing the exact arguments, the risky one also needs a PIN; tool calls per turn are capped. I tested it by assuming the model obeys the attacker and measuring what the policy layer does: no call ran without approval. The remaining risk is a human approving a bad reversible action.

**What if the model hallucinates?**
For tool calls, strict schemas reject bad arguments and unknown tools never reach a prompt. For reports, output must be fixed-choice JSON, evidence must cite real alert ids, and any IP, program name or technique that is not in the incident is flagged; ungrounded action targets are dropped, and after one retry a rule-based report is used.

**How is cloud mode private?**
Local is the default. Cloud is opt-in per session. IPs, usernames, the computer name, e-mails, secrets and paths are replaced by placeholders before sending and restored locally. `/sent` shows exactly what went out. I measured the leak rate (2 of 34 values) and documented the known gaps.

**How did you evaluate, and what do the numbers mean?**
Labelled scenarios with ground truth, run through the real rules. They show the system behaves as designed on defined cases and where it does not. They do not show real-world rates: the scenarios are simulated and the rules were tuned on them.

**What did the evaluation teach you?**
Four concrete things: a benign `git clone` triggered my critical ransomware rule and outranked a real brute force, so I split the rule (ransomware modifies or deletes, bulk creation is normal); excluding developer folders cut noise but created an evasion, which I documented; an unbounded number of tool calls per reply could drain API quotas, so I capped them; and my redactor once hid a value twice and leaked folders with spaces, both fixed.

**How does incident scoring work? Why not machine learning?**
A sum of named contributions (worst severity, number of attack stages, an entity-linked chain in attack order, alert count, reputation) with the breakdown shown for each incident. I had no labelled real data, so a learned model would be unjustified, and an explainable score is easier to debug. I say openly that the weights are my judgement.

**Walk me through an attack end to end.**
A program starts from Temp: SUSPICIOUS_PROCESS_LOCATION fires and the file hash is looked up. It opens a port: NEW_LISTENING_PORT, linked through the program name. Documents are rewritten: MASS_FILE_CHANGE. They group into one incident (Probable ransomware-style intrusion, P1) with reasons listed. `/report` explains it. If I ask to block an address, the gate checks it and asks me.

**What are the biggest limitations?**
One machine, 5-second polling, simulated evaluation, heuristic scoring. Not monitored: scheduled tasks and services. Evasions I know about: slow-and-low activity and hiding under developer folders. The audit log is tamper-evident, not tamper-proof.

**How would you scale it?**
Separate agents from a server with an authenticated ingest API, a normalized event schema, PostgreSQL, detection workers, a dashboard with login, more sources (Linux logs, Suricata), Sigma rule import, CI with dependency scanning. That is the six-month plan.

**What is the audit log, and what are its limits?**
Append-only JSON lines where each record includes the hash of the previous one, so edits or deletions are detectable. An attacker who can rewrite the entire file can rebuild the chain; shipping records off the machine would fix that.

**What would you do differently?**
Start the evaluation harness earlier (it found real bugs), pin dependencies from day one, and design the privileged firewall action as a separate helper process instead of asking for an elevated shell.

## Claims to avoid

| Don't say | Say instead |
|---|---|
| "Enterprise-grade" or "production-ready" | "lab-scale prototype built on industry patterns" |
| "Detects 79% of attacks" | "detected 19 of 24 simulated attack scenarios; here are the 5 misses and why" |
| "Immune to prompt injection" | "in 22 injection cases, assuming the model obeys the attacker, no action ran without human approval" |
| "AI detects threats" | "rules detect; AI explains and the gate controls actions" |
| "Fully private" | "local by default; cloud is opt-in, redacted, and the leak rate is measured" |
| "Real-world false-positive rate of 33%" | "33% on a deliberately hard benign set" |

## Resume bullets (adjust the numbers if you re-run and they change)

- Built **Fluxo**, a local-first AI-assisted SOC prototype for Windows endpoints in Python: 14 detection rules mapped to MITRE ATT&CK (including Suricata IDS alerts), reputation enrichment (AbuseIPDB, VirusTotal), and correlation of alerts into scored, ranked incidents.
- Designed a **policy gate for AI tool use** (allowlist, schema validation, human confirmation, PIN, tamper-evident audit log); across 22 prompt-injection cases (33 tool calls) with a fully compliant attacker model, no action ran without approval.
- Built an **evaluation harness** (42 detection scenarios, 8 incident days, 22 injection cases, redaction leak test) with pinned results; tuning raised simulated-attack detection from 50% to 79%, with remaining gaps documented.
- Added a **privacy-preserving cloud mode** that redacts IPs, names, paths and secrets before sending text to an LLM, and an **AI incident analyst** whose reports are validated against the incident evidence.
- Built a **local-vs-cloud AI analyst comparison** (Ollama vs Gemini) measuring accuracy, privacy leakage, latency, and estimated cost on the same labeled incidents; local model sends zero data off the machine.

## Before you present it

- [ ] `python -m pytest tests -q` passes and `python -m tests.eval all` runs
- [ ] The README renders on GitHub (diagrams visible) and no key or `.env` is in the repository
- [ ] You can explain every file in `policy/gate.py` and `core/detection/incidents.py` without looking
- [ ] You ran at least one model-based evaluation yourself and know its numbers
- [ ] The 3-minute demo is recorded and linked from the README
