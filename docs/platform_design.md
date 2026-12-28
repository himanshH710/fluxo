# Platform design (Month 1)

How Fluxo grows from one machine into a small client-server platform without rewriting the parts that already work. This document records what exists now, what is planned next, and why.

## Status

| Piece | State |
|---|---|
| Normalized event schema (ECS-aligned) with lossless conversion | built, tested |
| Authenticated ingest API (FastAPI): events in, alerts and incidents out | built, tested |
| Agent transport: spool, batching, backoff, TLS rules | built, tested |
| Token administration (local CLI), revocation, audit log | built, tested |
| Same detection pipeline for local and server mode | built; parity test over all 36 scenarios |
| Storage on SQLite or PostgreSQL with versioned migrations | built; the whole test suite passes on both |
| Ingest throughput measurement | built (`scripts/benchmark_ingest.py`) |
| Docker Compose, TLS reverse proxy | planned (next part) |
| Dashboard, Sigma import, more log sources | planned (months 2 to 5) |

## Goals and non-goals

**Goals.** Several agents report to one server. The server validates everything it receives, never trusts an agent beyond its own host, and produces exactly the alerts the local pipeline would. The existing engine, incident builder, AI analyst and policy gate keep working unchanged.

**Non-goals for Month 1.** Multi-tenancy, horizontal scaling of the detection workers, a managed message queue, and a web UI. They are listed under "Scaling path" so the design does not block them.

## Architecture

```mermaid
flowchart LR
  subgraph Hosts["Monitored machines"]
    A1["Agent: collectors, spool, transport"]
    A2["Agent: another host"]
  end
  A1 -->|"HTTPS, bearer token, batches of normalized events"| API
  A2 -->|"HTTPS, bearer token"| API
  subgraph Server["Fluxo server"]
    API["Ingest API: auth, rate limits, validation, host binding"]
    API --> P["Pipeline: dedupe by event id, detection rules"]
    P --> S[("Store: events, alerts, agents, incident state")]
    S --> Q["Query API: alerts, incidents"]
    ADM["Admin CLI on the server: create and revoke agent tokens"] --> S
  end
  Q --> U["Chat assistant today, dashboard later"]
```

The agent no longer needs to run detection in this mode: it collects, normalizes and ships. The server owns the rules, enrichment, incident building and the audit log.

## Normalized event schema

Field names follow the Elastic Common Schema where a natural field exists. The rest travel in a `fluxo` extension bag. The format carries a `schema_version` ("1"); changes within a major version are additive only.

```json
{
  "event_id": "9d7f52e8-3c75-4d94-8c5d-02ef3f45f59e",
  "@timestamp": "2026-12-23T10:00:00.250000Z",
  "event": {"kind": "event", "category": "authentication", "type": "start", "action": "failed_logon", "outcome": "failure"},
  "host": {"name": "PC-LAB"},
  "user": {"name": "admin"},
  "source": {"ip": "198.51.100.9"},
  "fluxo": {"logon_type": "3"},
  "schema_version": "1"
}
```

| Internal event | ECS category and type | ECS fields | Extension bag |
|---|---|---|---|
| process_start | process / start | process.name, process.pid, process.executable, user.name | anything else |
| listen_port_new | network / start | process.name, source.ip, source.port | exposed |
| failed_logon | authentication / start, outcome failure | user.name, source.ip | logon_type (and ip when it is not a real address, such as "-") |
| file_created, file_modified, file_deleted | file / creation, change, deletion | file.directory, file.path, file.sha256 | old_sha256 |
| startup_entry_new | registry / creation | registry.path, registry.value, process.executable | has_args |
| usb_device_new | host / info | none | mountpoint, fstype |
| outbound_spike | network / info | none | mb_sent, seconds, mbps, baseline_mbps |

A value that does not fit its ECS field (for example the logon address "-") is kept in the bag under its original name, so conversion in both directions is lossless. A test converts all 1,145 events of the evaluation scenarios and checks they come back identical.

Validation is strict: unknown fields are rejected at every level, control characters are refused, lengths are capped, IPs and ports are checked, timestamps must carry a time zone, the event id must be a UUID, and the extension bag holds at most 24 simple values.

## API

| Method and path | Scope | Purpose |
|---|---|---|
| `GET /healthz` | none | liveness, version, schema version |
| `POST /v1/events` | ingest | send a batch: `{"events": [ ... ]}` |
| `GET /v1/alerts` | read | recent alerts (`limit`, `min_severity`) |
| `GET /v1/incidents` | read | ranked incident queue (`limit`, `min_priority`, `status`) |
| `GET /v1/incidents/{incident_id}` | read | one incident with timeline, score reasons and next steps |

There is intentionally no endpoint to create or list agents or tokens, and the interactive API documentation is switched off.

`POST /v1/events` response:

```json
{"accepted": 25, "duplicates": 0, "rejected_count": 0, "rejected": [], "alerts_created": 1}
```

Each rejected event is reported with its index and a reason, and submitted values are never echoed back. A batch is never failed as a whole because of one bad event.

| Status | Meaning |
|---|---|
| 200 | processed (look at `rejected` for per-event problems) |
| 400 | body is not JSON |
| 401 | missing, unknown or revoked token |
| 403 | token lacks the needed scope |
| 413 | body too large (default 1 MB) |
| 422 | wrong shape, too many events (default 500), or invalid query parameter |
| 429 | rate limit (default 120 requests per minute per agent) or too many failed logins from one address, with `Retry-After` |
| 500 | unexpected error, generic message only; details go to the audit log |

## Authentication and authorization

- **Tokens** look like `fx_` followed by 43 random URL-safe characters (256 bits). They are shown once at creation. Only the SHA-256 hash is stored, so a copy of the database does not reveal usable tokens.
- **Scopes:** `ingest` (send events) and `read` (query). Neither implies the other.
- **Host binding:** every agent is registered for one computer name, and events claiming any other host are rejected, so a compromised agent cannot forge activity for another machine.
- **Revocation** takes effect on the next request.
- **Administration** happens only on the server machine with `python -m server.admin`. Creation, revocation, failed logins, rejected scopes and every ingest call are written to the hash-chained audit log, which stores counts and identifiers and never tokens.
- **Transport security:** the server refuses to listen on a non-loopback address without TLS, and the agent refuses `http://` to any other machine. Both have an explicit lab-only override.
- **Throttling:** per-agent request limit, plus a separate limit on failed authentications per client address.

## Processing semantics

- **Idempotency.** Events carry a UUID and the store has a unique index on it, so a retry after a timeout cannot create duplicate events or duplicate alerts.
- **Ordering.** Events in a batch are processed in time order. Detection windows use event timestamps, not arrival time, so a delayed batch still counts correctly.
- **Time limits.** Events more than 5 minutes in the future or older than the 7-day retention are rejected.
- **Same rules everywhere.** The server calls the same `detect_and_store` pipeline as the local agent. A test posts every evaluation scenario through the API and checks the alerts match the local result exactly.
- **Engine state** (threshold windows, cooldowns) is held in memory, guarded by a lock. A server restart resets it, which can delay an alert that straddles the restart. This is a documented limitation.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| Server unreachable | agent keeps events in a spool file (cap 10,000, oldest dropped with one warning), retries with exponential backoff from 1 s up to 60 s |
| Token rejected | spool is kept, one warning, retry every 60 s until the token is fixed |
| Rate limited | agent waits for `Retry-After` |
| Batch too big for the server | agent halves the batch size and retries |
| One event is invalid | that event is dropped and counted; the rest of the batch is accepted |
| Duplicate delivery | counted as duplicates, no second alert |
| Agent clock wrong | events are rejected with a clear reason until the clock is fixed |

## Data model changes

`events` gains `event_id` (unique when present) and `agent_id`. A new `agents` table holds id, name, bound host, scopes, token hash, creation and last-seen times, and a revoked flag. Existing local databases are upgraded in place the first time they are opened.

## Storage

All storage goes through `core/store/db.py`, a set of functions that the rest of Fluxo already used. It is now implemented on SQLAlchemy over one schema definition (`core/store/schema.py`), so the same code runs on SQLite (the default, one local file) and PostgreSQL (set `FLUXO_DB_URL`). Nothing outside the storage module changed.

- **Migrations.** PostgreSQL databases are built by Alembic migrations (`migrations/`), applied automatically on start or with `python -m core.store.migrate upgrade`. A test applies the migrations to an empty database and asserts they match the schema in the code exactly; another applies and reverses them.
- **Old SQLite files** from earlier versions are upgraded in place (missing columns and indexes are added) and keep their data.
- **De-duplication** relies on a unique index on `event_id`, so it stays correct when several requests race. A test sends the same 60 events from six threads at once and expects each to be stored exactly once.
- **Testing on both databases.** The full suite runs on SQLite by default. With `FLUXO_TEST_PG_URL` set it runs against PostgreSQL, each test in its own empty schema. Continuous integration runs both. Tests also never touch the real `data/fluxo.db`.
- **Throughput.** `python scripts/benchmark_ingest.py` posts events to the in-process server and reports events per second and batch latency. Results depend on the machine; run it on yours before quoting a number.

## Scaling path (not built)

Partition work by host so detection can run in several workers; move detection state out of process memory; put a queue between ingest and detection to absorb bursts; add a read replica for the dashboard. None of these change the wire format or the API.

## Risks and open questions

- **Detection state loss on restart.** Acceptable for now; revisit when state moves out of memory.
- **Single token per agent.** Rotation is create-new, switch, revoke-old. A rotation command is a possible later addition.
- **Batch signing.** Tokens authenticate the sender but do not prove a batch was not altered after leaving a machine that has no TLS. TLS covers this; signed batches could add end-to-end integrity.
- **Retention.** 7 days of raw events is a default, not a studied choice.

## Month 1 checklist

- [x] Normalized event schema with lossless conversion and strict validation
- [x] Ingest API with tokens, scopes, host binding, limits and audit trail
- [x] Agent transport with spool, backoff and TLS rules
- [x] Local and server pipelines proven equivalent on all scenarios
- [x] End-to-end run over real HTTP between separate processes
- [x] Storage on SQLite and PostgreSQL behind one interface, with versioned migrations
- [x] Whole test suite passing on both databases; CI runs both
- [x] Throughput benchmark script (run it on your machine and record the result)
- [ ] Docker Compose (server, database, TLS proxy)
