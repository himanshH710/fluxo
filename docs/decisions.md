# Design decisions

Short records of the choices that shape Fluxo, why they were made, and what they cost.

## 1. Rules detect; the AI explains
**Decision.** Detection is deterministic YAML rules. The model never decides whether something is an attack in the pipeline; it writes explanations and answers questions.
**Why.** Rules are testable, fast and explainable, and an attacker cannot talk them out of firing. A model can be fooled by text inside the data it reads.
**Cost.** Rules miss what they do not describe. The gaps are listed in the evaluation instead of being hidden.

## 2. Every action goes through one policy gate
**Decision.** The model can only name a tool and arguments. A gate validates, asks the human, runs and logs.
**Why.** Safety then depends on small, testable code and not on the model behaving.
**Cost.** Reversible actions need one click. A distracted user could approve a bad block. Mitigations: protected lists, visible arguments, the model's stated reason shown, undo tools.

## 3. Tier rules live in code, not in configuration
**Decision.** The allowlist maps tools to tiers, but what a tier requires is hard-coded.
**Why.** Editing a config file must not be able to weaken confirmation or the PIN.
**Cost.** Changing a tier's behaviour needs a code change and a test update.

## 4. Treat all collected data as untrusted
**Decision.** Tool results, alert text and reputation data are wrapped in a tagged block (with `<` and `>` escaped) and the system prompt says never to follow instructions inside it.
**Why.** File names, process names and log lines are attacker-controlled.
**Cost.** This reduces, but cannot eliminate, the chance that a model is steered. That is why the gate does not rely on it.

## 5. Local-first, with an optional redacted cloud mode
**Decision.** The local model is the default. Cloud mode is opt-in per session, redacts identifying details first, caps usage and falls back to local on any failure.
**Why.** Security telemetry is sensitive, and the free cloud tier may use prompts to improve products.
**Cost.** Redaction is pattern-based and has documented leaks (names it does not know, file names containing spaces).

## 6. Validate model output instead of trusting it
**Decision.** Reports must be strict JSON from fixed choices, cite real alert ids, and mention only facts present in the incident. Invalid output gets one retry and then a template fallback.
**Why.** Small local models hallucinate details and break formats.
**Cost.** Some valid-but-unusual answers are rejected. The measured fallback rate is reported.

## 7. A transparent incident score instead of a learned one
**Decision.** Priority is a sum of named contributions that is shown with each incident.
**Why.** There is no labelled real-world data to train on, and an explainable score is easier to defend and debug.
**Cost.** The weights are my judgment. They are tuned on simulated scenarios and need real data to validate.

## 8. Evaluation is part of the product
**Decision.** Scenarios, injection cases and a redaction corpus ship with the code, and the tests pin the results. Every miss and false alarm must carry a written reason, or the tests fail.
**Why.** Numbers without ground truth are marketing. Pinned results make regressions and silent tuning visible.
**Cost.** Changing a rule means updating scenarios and expected results on purpose. That is the intent.

## 9. SQLite and a single process for now
**Decision.** One local SQLite file, agent and chat as separate processes.
**Why.** Zero setup and enough for one machine.
**Cost.** No multi-host support, no access control and no encryption at rest. The planned platform phase moves to an ingest API and PostgreSQL.

## 10. Findings from evaluation changed the design
- A benign `git clone` triggered the critical ransomware rule and outranked a real brute force. Ransomware modifies or deletes existing files; bulk creation is normal. The rule now watches modifications and deletions, and creation alone is a separate low-severity rule.
- Developer folders (`node_modules`, `.git`, `venv`) caused false alarms and are excluded, which opens a documented evasion.
- One AI reply could trigger unlimited lookups and drain API quotas, so tool calls per turn are capped.
- The redactor once hid a value twice and broke restoring it, and it leaked folder names containing spaces. Both were fixed and tested.
