# ADR-002: Normalized Event Schema (ECS-Aligned)

## Status
Accepted

## Context
Fluxo collects events from multiple sources (Windows agent, Linux agent, Suricata IDS). Each source has its own event format. We needed a single, lossless, validated format that all components (agent, server, detection engine, storage) can use.

## Decision
Define a normalized event schema in `core/schema.py` that follows Elastic Common Schema (ECS) field names where a natural field exists (event.category, host.name, process.executable, source.ip, user.name, file.path, etc.). Anything without an ECS home travels in a `fluxo` extension bag.

Key properties:
- **Lossless conversion:** Internal event dicts <-> normalized format is lossless in both directions
- **Strict validation:** Unknown fields rejected at every level, control characters refused, lengths capped, IPs and ports checked, timestamps must carry a time zone, event id must be a UUID, extension bag holds at most 24 simple values
- **schema_version field:** Changes within a major version are additive only
- **Conversion module:** `to_normalized()` and `from_normalized()` handle both directions

## Consequences
- All detection rules work the same regardless of event source
- Server mode and local mode use identical detection pipelines (proven equivalent by test)
- Agents can run on Windows, Linux (WSL2), or send events to a server
- New event types require schema changes, which are visible and versioned

## Related
- `core/schema.py` — schema definition
- `tests/test_schema.py` — schema tests including 1,145 scenario events round-trip
- `core/detection/engine.py` — detection engine using normalized events
- `agent/transport.py` — agent sending normalized events to server
