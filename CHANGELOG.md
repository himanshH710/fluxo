# Changelog

Milestones in the order they were built (December 2026).

- **0.1** Policy gate (allowlist, tiers, schema validation, PIN with lockout) and a tamper-evident audit log.
- **0.2** Local assistant on Ollama with read-only tools, strict argument handling and untrusted-data wrapping.
- **0.3** Endpoint agent (processes, listening ports, file changes) and the YAML rule engine with MITRE tags.
- **0.4** Optional Gemini cloud mode: redactor, router, rate limits and automatic fallback to the local model.
- **0.5** Reputation enrichment (AbuseIPDB, VirusTotal) with a shared cache and daily and per-minute limits.
- **0.6** Response actions: Windows Firewall block and unblock, quarantine and restore, stop process, action journal.
- **0.7** Evaluation harness: detection scenarios, prompt-injection cases, redaction corpus, model-based tests.
- **0.8** USB, startup-entry and upload-spike detections; incident grouping, scoring and ranking.
- **0.9** AI incident analyst with output validation and a rule-based baseline.
- **0.10** Documentation: architecture, threat model, decisions, evaluation, demo and interview guides; CI and a secrets check.
- **0.11** Platform foundation: ECS-aligned normalized event schema, authenticated ingest and query API, agent transport with spool and backoff, token administration, local and server pipelines proven equivalent.
- **0.12** Storage rebuilt on SQLAlchemy: one schema for SQLite and PostgreSQL, Alembic migrations, in-place upgrade of old SQLite files, whole test suite on both databases, tests isolated from the real database, ingest benchmark.
