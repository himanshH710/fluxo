"""Fluxo ingest and query API.

Agents POST normalized events to /v1/events with a bearer token. The server validates each
event, refuses events for a host other than the one the token was issued for, drops
duplicates, runs the same detection pipeline as the local agent, and stores the alerts.
There is no network endpoint for creating agents or tokens: that is done on the server
machine with `python -m server.admin`.
"""

import json
import math
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from core.detection.engine import DetectionEngine, load_rules
from core.enrich.service import enrich_targets
from core.pipeline import ingest
from core.schema import KNOWN_ACTIONS, SCHEMA_VERSION, NormalizedEvent, from_normalized
from core.store.db import PROJECT_ROOT, touch_agent
from policy.audit import AuditLog
from server.auth import Agent, authenticate
from server.ratelimit import RateLimiter
from tools.query.recent_alerts import recent_alerts
from tools.query.recent_incidents import get_incident, recent_incidents

VERSION = "0.1"


@dataclass
class ServerConfig:
    audit_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("FLUXO_SERVER_AUDIT", PROJECT_ROOT / "logs" / "server_audit.jsonl")
        )
    )
    rules_dir: Path | None = None
    max_body_bytes: int = 1_000_000
    max_events: int = 500
    max_age_seconds: float = 7 * 86400  # matches event retention
    max_future_seconds: float = 300  # tolerated clock skew
    requests_per_minute: int = 120
    failed_auth_per_minute: int = 20
    enrich: bool = field(default_factory=lambda: os.getenv("FLUXO_SERVER_ENRICH", "0") == "1")
    clock: callable = time.monotonic
    now: callable = time.time


def _brief(error: ValidationError) -> str:
    first = error.errors()[0]  # never echo the submitted value, only where and why it failed
    return (".".join(str(p) for p in first["loc"]) + ": " + first["msg"])[:200]


def create_app(config: ServerConfig | None = None) -> FastAPI:
    cfg = config or ServerConfig()
    engine = DetectionEngine(load_rules(cfg.rules_dir) if cfg.rules_dir else load_rules())
    engine_lock = threading.Lock()
    audit = AuditLog(cfg.audit_path)
    limiter = RateLimiter(cfg.requests_per_minute, 60.0, cfg.clock)
    fail_limiter = RateLimiter(cfg.failed_auth_per_minute, 60.0, cfg.clock)
    enricher = enrich_targets if cfg.enrich else None
    app = FastAPI(
        title="Fluxo ingest API", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None
    )

    def require(scope: str):
        def dependency(request: Request) -> Agent:
            client = request.client.host if request.client else "unknown"
            header = request.headers.get("authorization", "")
            token = header[7:].strip() if header[:7].lower() == "bearer " else ""
            agent = authenticate(token) if token else None
            if agent is None:
                ok, wait = fail_limiter.allow(client)
                audit.log(
                    "auth_failed",
                    client=client,
                    reason="missing token" if not token else "unknown or revoked token",
                )
                if not ok:
                    raise HTTPException(
                        429,
                        "too many failed attempts",
                        headers={"Retry-After": str(math.ceil(wait))},
                    )
                raise HTTPException(
                    401, "invalid or missing token", headers={"WWW-Authenticate": "Bearer"}
                )
            if scope not in agent.scopes:
                audit.log("forbidden", agent=agent.agent_id, needed=scope)
                raise HTTPException(403, f"this token does not have the '{scope}' scope")
            ok, wait = limiter.allow(agent.agent_id)
            if not ok:
                raise HTTPException(
                    429, "rate limit exceeded", headers={"Retry-After": str(math.ceil(wait))}
                )
            touch_agent(agent.agent_id)
            return agent

        return dependency

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": VERSION, "schema_version": SCHEMA_VERSION}

    def process_batch(agent: Agent, events: list) -> dict:
        now, accepted, rejected = cfg.now(), [], []
        for index, raw in enumerate(events):
            try:
                event = NormalizedEvent.model_validate(raw)
            except ValidationError as e:
                rejected.append({"index": index, "reason": _brief(e)})
                continue
            if event.host.name != agent.host:
                reason = "host does not match the host this token was issued for"
            elif event.event.action not in KNOWN_ACTIONS:
                reason = f"unknown event action '{event.event.action}'"
            elif event.timestamp.timestamp() > now + cfg.max_future_seconds:
                reason = "timestamp is in the future"
            elif event.timestamp.timestamp() < now - cfg.max_age_seconds:
                reason = "timestamp is older than the retention period"
            else:
                internal = from_normalized(event)
                internal["event_id"] = str(event.event_id)
                accepted.append(internal)
                continue
            rejected.append({"index": index, "reason": reason})
        with engine_lock:
            fresh, alerts = ingest(accepted, engine, agent.agent_id, enricher)
        result = {
            "accepted": len(fresh),
            "duplicates": len(accepted) - len(fresh),
            "rejected_count": len(rejected),
            "rejected": rejected[:50],
            "alerts_created": len(alerts),
        }
        audit.log(
            "ingest",
            agent=agent.agent_id,
            received=len(events),
            accepted=result["accepted"],
            duplicates=result["duplicates"],
            rejected=len(rejected),
            alerts=len(alerts),
        )
        return result

    @app.post("/v1/events")
    async def post_events(request: Request, agent: Agent = Depends(require("ingest"))):
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > cfg.max_body_bytes:
            raise HTTPException(413, "request body too large")
        body = await request.body()
        if len(body) > cfg.max_body_bytes:
            raise HTTPException(413, "request body too large")
        try:
            payload = json.loads(body)
        except ValueError:
            raise HTTPException(400, "body is not valid JSON")
        if not (
            isinstance(payload, dict)
            and set(payload) == {"events"}
            and isinstance(payload["events"], list)
        ):
            raise HTTPException(422, 'body must be {"events": [ ... ]}')
        if len(payload["events"]) > cfg.max_events:
            raise HTTPException(422, f"at most {cfg.max_events} events per request")
        return await run_in_threadpool(process_batch, agent, payload["events"])

    @app.get("/v1/alerts")
    def get_alerts(
        limit: int = Query(50, ge=1, le=200),
        min_severity: str = Query("low", pattern="^(low|medium|high|critical)$"),
        _agent: Agent = Depends(require("read")),
    ):
        return {"alerts": recent_alerts(limit=limit, min_severity=min_severity)}

    @app.get("/v1/incidents")
    def get_incidents(
        limit: int = Query(20, ge=1, le=100),
        min_priority: str = Query("P4", pattern="^P[1-4]$"),
        status: str = Query("", pattern="^(|open|investigating|closed)$"),
        _agent: Agent = Depends(require("read")),
    ):
        return {
            "incidents": recent_incidents(limit=limit, min_priority=min_priority, status=status)
        }

    @app.get("/v1/incidents/{incident_id}")
    def get_one_incident(incident_id: int, _agent: Agent = Depends(require("read"))):
        found = get_incident(incident_id)
        if found.get("status") == "error":
            raise HTTPException(404, found["reason"])
        return found

    @app.exception_handler(Exception)
    async def unexpected(_request: Request, exc: Exception):
        audit.log("server_error", error=type(exc).__name__)
        return JSONResponse({"detail": "internal error"}, status_code=500)

    return app
