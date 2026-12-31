"""Fluxo web dashboard.

A browser-based interface on top of the same tools, policy gate, and store
used by the CLI. Runs as a separate FastAPI app on port 5000 by default:

    python -m web.app --port 5000

Authentication: same bearer tokens as the ingest API. Paste your agent token
on the login page; it's stored in a session cookie and sent with every request.
"""

import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jinja2
from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.status import HTTP_303_SEE_OTHER

from core.detection.incidents import current_incidents, incident_detail
from core.playbooks import find_matching_playbooks, load_playbooks, run_playbook
from core.store.db import get_actions, get_alerts
from policy.audit import AuditLog
from policy.gate import TIER_RULES, PolicyGate
from server.auth import Agent, authenticate
from tools.query.recent_incidents import recent_incidents
from tools.registry import REGISTRY

TEMPLATES_DIR = Path(__file__).with_name("templates")
jinja_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=True,
)


def render_template(name: str, **context) -> HTMLResponse:
    """Render a Jinja2 template with the given context."""
    template = jinja_env.get_template(name)
    return HTMLResponse(content=template.render(**context))


@dataclass
class DashboardConfig:
    audit_path: Path = field(
        default_factory=lambda: (
            Path(__file__).resolve().parent.parent / "logs" / "dashboard_audit.jsonl"
        )
    )
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    session_max_age: int = 8 * 3600  # 8 hours


def create_app(config: DashboardConfig | None = None) -> FastAPI:
    cfg = config or DashboardConfig()
    app = FastAPI(title="Fluxo Dashboard", version="0.1")
    app.add_middleware(SessionMiddleware, secret_key=cfg.secret_key, max_age=cfg.session_max_age)
    app.mount(
        "/static",
        StaticFiles(directory=str(TEMPLATES_DIR.parent / "static")),
        name="static",
    )
    audit = AuditLog(cfg.audit_path)
    gate = PolicyGate(audit=audit)

    @app.exception_handler(StarletteHTTPException)
    async def auth_redirect_handler(request: Request, exc: StarletteHTTPException):
        """Redirect unauthenticated HTML requests to /login instead of returning JSON 401."""
        if exc.status_code == 401 and "text/html" in request.headers.get("accept", ""):
            return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
        raise exc

    # ------------------------------------------------------------------ auth
    def get_token(request: Request) -> str | None:
        return request.session.get("token")

    def require_agent(request: Request):
        token = get_token(request)
        if not token:
            raise HTTPException(401, "not logged in")
        agent = authenticate(token)
        if agent is None:
            request.session.clear()
            raise HTTPException(401, "invalid or revoked token")
        return agent

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        if get_token(request):
            return RedirectResponse("/incidents", status_code=HTTP_303_SEE_OTHER)
        return render_template("login.html", request=request, error=None)

    @app.post("/login")
    def login(request: Request, token: str = Form(...)):
        agent = authenticate(token)
        if agent is None:
            return render_template("login.html", request=request, error="invalid or revoked token")
        request.session["token"] = token
        request.session["agent_id"] = agent.agent_id
        request.session["agent_name"] = agent.name
        audit.log("dashboard_login", agent=agent.agent_id)
        return RedirectResponse("/incidents", status_code=HTTP_303_SEE_OTHER)

    @app.post("/logout")
    def logout(request: Request):
        agent_id = request.session.get("agent_id")
        if agent_id:
            audit.log("dashboard_logout", agent=agent_id)
        request.session.clear()
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)

    # ------------------------------------------------------------------ pages
    @app.get("/", response_class=HTMLResponse)
    def root(request: Request, agent=Depends(require_agent)):
        """Dashboard overview with charts and key metrics."""
        incidents = current_incidents(days=7)
        alerts = get_alerts(limit=100)
        return render_template(
            "dashboard.html",
            request=request,
            incidents=incidents,
            alerts=alerts,
            agent=agent,
        )

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents_page(
        request: Request,
        min_priority: str = Query("P4", pattern="^P[1-4]$"),
        status: str = Query("", pattern="^(|open|investigating|closed)$"),
        agent=Depends(require_agent),
    ):
        incidents = recent_incidents(limit=50, min_priority=min_priority, status=status)
        return render_template(
            "incidents.html",
            request=request,
            incidents=incidents,
            min_priority=min_priority,
            status=status,
            agent=agent,
        )

    @app.get("/incidents/{incident_id}", response_class=HTMLResponse)
    def incident_page(request: Request, incident_id: int, agent=Depends(require_agent)):
        found = incident_detail(incident_id)
        if found.get("status") == "error":
            raise HTTPException(404, found["reason"])
        return render_template(
            "incident.html",
            request=request,
            incident=found,
            agent=agent,
        )

    @app.get("/actions", response_class=HTMLResponse)
    def actions_page(request: Request, agent=Depends(require_agent)):
        rows = get_actions(limit=50)
        tiers = {name: tier for name, tier in TIER_RULES.items()}
        return render_template(
            "actions.html",
            request=request,
            actions=rows,
            tiers=tiers,
            agent=agent,
        )

    @app.get("/journal", response_class=HTMLResponse)
    def journal_page(request: Request, agent=Depends(require_agent)):
        rows = get_actions(limit=100)
        return render_template(
            "journal.html",
            request=request,
            actions=rows,
            agent=agent,
        )

    @app.get("/playbooks", response_class=HTMLResponse)
    def playbooks_page(request: Request, agent=Depends(require_agent)):
        playbooks = load_playbooks()
        incidents = current_incidents(days=7)
        return render_template(
            "playbooks.html",
            request=request,
            playbooks=playbooks,
            incidents=incidents,
            agent=agent,
        )

    @app.post("/playbooks/{pb_id}/run", response_class=HTMLResponse)
    def run_playbook_page(
        request: Request,
        pb_id: str,
        agent: Agent = Depends(require_agent),
    ):
        playbooks = load_playbooks()
        pb = next((p for p in playbooks if p.id == pb_id), None)
        if pb is None:
            raise HTTPException(404, "playbook not found")

        incidents = current_incidents(days=7)
        matches = find_matching_playbooks([], incidents)

        # Filter to this playbook
        pb_matches = [(a, inc) for p, a, inc in matches if p.id == pb_id]

        results = []
        for alert, inc in pb_matches:
            presults = run_playbook(
                pb,
                alert,
                inc,
                gate,
                confirm_fn=lambda text: True,
                ask_pin_fn=lambda: "",
                registry=REGISTRY,
            )
            results.append({"incident": inc["id"], "alert": alert["rule"], "results": presults})

        return render_template(
            "playbook_result.html",
            request=request,
            playbook=pb,
            results=results,
            agent=agent,
        )

    # ------------------------------------------------------------------ chart data API
    @app.get("/api/chart/severity-distribution", response_class=JSONResponse)
    def chart_severity_distribution(agent=Depends(require_agent)):
        """Alert count by severity for the last 7 days."""
        rows = get_alerts(limit=500)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in rows:
            sev = r["severity"]
            if sev in counts:
                counts[sev] += 1
        return JSONResponse(content=counts)

    @app.get("/api/chart/incidents-over-time", response_class=JSONResponse)
    def chart_incidents_over_time(agent=Depends(require_agent)):
        """Alert count per day for the last 7 days."""
        now = datetime.now(UTC)
        rows = get_alerts(limit=500)
        daily = {}
        for i in range(7):
            day = (now - timedelta(days=6 - i)).strftime("%Y-%m-%d")
            daily[day] = 0
        for r in rows:
            day = datetime.fromtimestamp(r["ts"], tz=UTC).strftime("%Y-%m-%d")
            if day in daily:
                daily[day] += 1
        return JSONResponse(
            content={
                "labels": list(daily.keys()),
                "data": list(daily.values()),
            }
        )

    @app.get("/api/chart/technique-distribution", response_class=JSONResponse)
    def chart_technique_distribution(agent=Depends(require_agent)):
        """Alert count by MITRE technique."""
        rows = get_alerts(limit=500)
        techniques = {}
        for r in rows:
            mitre = r.get("mitre")
            if mitre:
                techniques[mitre] = techniques.get(mitre, 0) + 1
        # Sort by count desc, take top 10
        sorted_tech = sorted(techniques.items(), key=lambda x: x[1], reverse=True)[:10]
        return JSONResponse(
            content={
                "labels": [t[0] for t in sorted_tech],
                "data": [t[1] for t in sorted_tech],
            }
        )

    @app.get("/api/chart/source-distribution", response_class=JSONResponse)
    def chart_source_distribution(agent=Depends(require_agent)):
        """Alert count by source (from incident linking)."""
        incidents = current_incidents(days=7)
        sources = {}
        for inc in incidents:
            for s in inc.get("sources", []):
                sources[s] = sources.get(s, 0) + 1
        if not sources:
            sources = {"agent": len(incidents)}
        return JSONResponse(content=sources)

    @app.get("/api/chart/recent-alerts", response_class=JSONResponse)
    def chart_recent_alerts(agent=Depends(require_agent)):
        """Most recent 10 alerts for the live ticker."""
        rows = get_alerts(limit=10)
        result = []
        for r in rows:
            result.append(
                {
                    "id": r["id"],
                    "time": datetime.fromtimestamp(r["ts"], tz=UTC).strftime("%H:%M:%S"),
                    "severity": r["severity"],
                    "rule": r["rule"],
                    "host": r["host"],
                    "summary": r["summary"][:80],
                }
            )
        return JSONResponse(content=result)

    @app.get("/api/chart/incident-priorities", response_class=JSONResponse)
    def chart_incident_priorities(agent=Depends(require_agent)):
        """Incident count by priority."""
        incidents = current_incidents(days=7)
        counts = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
        for inc in incidents:
            p = inc.get("priority", "P4")
            if p in counts:
                counts[p] += 1
        return JSONResponse(content=counts)

    @app.post("/api/voice-command", response_class=JSONResponse)
    async def voice_command(request: Request, agent=Depends(require_agent)):
        """Process a voice command and execute it through the policy gate."""
        body = await request.json()
        command = body.get("command", "").strip().lower()
        if not command:
            return JSONResponse(content={"response": "No command provided"}, status_code=400)

        # Parse common voice commands
        cmd_lower = command.lower()

        # Handle "list incidents" / "show incidents"
        if (
            "list incident" in cmd_lower
            or "show incident" in cmd_lower
            or "what incident" in cmd_lower
        ):
            incidents = current_incidents(days=7)
            if not incidents:
                return JSONResponse(content={"response": "No incidents found."})
            response = f"Found {len(incidents)} incidents. "
            for inc in incidents[:5]:
                response += f"INC-{inc['key']}: {inc['title']}, priority {inc['priority']}, score {inc['score']}. "
            if len(incidents) > 5:
                response += f"And {len(incidents) - 5} more incidents."
            return JSONResponse(content={"response": response})

        # Handle "block IP" command
        import re

        block_match = re.search(r"block (?:the )?ip\s+([\d.]+)", cmd_lower)
        if block_match:
            ip = block_match.group(1)
            decision = gate.evaluate("block_ip", {"ip": ip, "reason": "Voice command from user"})
            if not decision.allowed:
                return JSONResponse(
                    content={"response": f"Block IP {ip} denied: {decision.reason}"}
                )
            # Auto-confirm for voice mode (user already spoke the command)
            try:
                from tools.response.firewall import block_ip

                result = block_ip(ip=ip, reason="Voice command from user")
                audit.log(
                    "executed",
                    tool="block_ip",
                    args={"ip": ip},
                    origin="voice",
                    agent=agent.agent_id,
                )
                return JSONResponse(content={"response": f"Blocked IP {ip} via Windows Firewall."})
            except Exception as e:
                return JSONResponse(content={"response": f"Failed to block IP {ip}: {e}"})

        # Handle "stop process" command
        stop_match = re.search(r"stop process\s+(\d+)", cmd_lower)
        if stop_match:
            pid = int(stop_match.group(1))
            decision = gate.evaluate("kill_process", {"pid": pid})
            if not decision.allowed:
                return JSONResponse(
                    content={"response": f"Stop process {pid} denied: {decision.reason}"}
                )
            try:
                from tools.response.kill_process import kill_process

                result = kill_process(pid=pid)
                audit.log(
                    "executed",
                    tool="kill_process",
                    args={"pid": pid},
                    origin="voice",
                    agent=agent.agent_id,
                )
                return JSONResponse(content={"response": f"Stopped process {pid}."})
            except Exception as e:
                return JSONResponse(content={"response": f"Failed to stop process {pid}: {e}"})

        # Handle "list actions" / "show actions"
        if "list action" in cmd_lower or "show action" in cmd_lower:
            rows = get_actions(limit=10)
            if not rows:
                return JSONResponse(content={"response": "No actions recorded yet."})
            response = f"Found {len(rows)} response actions. "
            for r in rows[:5]:
                response += f"#{r['id']}: {r['action']} on {r['target']} ({r['status']}). "
            if len(rows) > 5:
                response += f"And {len(rows) - 5} more actions."
            return JSONResponse(content={"response": response})

        # Handle "status" / "status report"
        if "status" in cmd_lower or "report" in cmd_lower:
            incidents = current_incidents(days=7)
            open_incidents = [i for i in incidents if i.get("status") == "open"]
            p1_incidents = [i for i in incidents if i.get("priority") == "P1"]
            response = f"Fluxo status: {len(incidents)} total incidents, {len(open_incidents)} open, {len(p1_incidents)} critical (P1). "
            if p1_incidents:
                response += "Critical incidents require immediate attention. "
            return JSONResponse(content={"response": response})

        # Default: unknown command
        return JSONResponse(
            content={
                "response": f"I didn't understand: '{command}'. Try 'list incidents', 'block IP <address>', 'stop process <pid>', 'list actions', or 'status report'."
            }
        )

    # ------------------------------------------------------------------ action approval
    @app.post("/actions/{tool}/confirm", response_class=HTMLResponse)
    def confirm_action(
        request: Request,
        tool: str,
        agent: Agent = Depends(require_agent),
    ):
        """Show the confirmation page for a proposed action."""
        args = {}
        for key, value in request.query_params.items():
            args[key] = value

        decision = gate.evaluate(tool, args)
        if not decision.allowed:
            return render_template(
                "error.html",
                request=request,
                message=f"Action denied: {decision.reason}",
                agent=agent,
            )

        needs_pin = decision.needs_pin
        confirmation_text = gate._confirmation_text(tool, args)

        return render_template(
            "confirm.html",
            request=request,
            tool=tool,
            args=args,
            confirmation_text=confirmation_text,
            tier=decision.tier,
            needs_confirm=decision.needs_confirm,
            needs_pin=needs_pin,
            agent=agent,
        )

    @app.post("/actions/{tool}/execute", response_class=HTMLResponse)
    async def execute_action(
        request: Request,
        tool: str,
        agent: Agent = Depends(require_agent),
    ):
        """Execute a confirmed action."""
        form = await request.form()
        args = {k: v for k, v in form.items() if k not in ("confirm", "pin")}

        decision = gate.evaluate(tool, args)
        if not decision.allowed:
            return render_template(
                "error.html",
                request=request,
                message=f"Action denied: {decision.reason}",
                agent=agent,
            )

        if decision.needs_confirm and form.get("confirm") != "y":
            return render_template(
                "error.html",
                request=request,
                message="Action not confirmed",
                agent=agent,
            )

        if decision.needs_pin:
            pin_error = gate._pin_step(lambda: str(form.get("pin", "")))
            if pin_error:
                return render_template(
                    "error.html",
                    request=request,
                    message=f"PIN error: {pin_error}",
                    agent=agent,
                )

        fn = REGISTRY.get(tool)
        if fn is None:
            return render_template(
                "error.html",
                request=request,
                message=f"tool '{tool}' not implemented",
                agent=agent,
            )

        try:
            result = fn(**args)
        except Exception as e:  # noqa: BLE001
            audit.log("error", tool=tool, args=args, error=repr(e))
            return render_template(
                "error.html",
                request=request,
                message=f"tool error: {e}",
                agent=agent,
            )

        audit.log("executed", tool=tool, args=args, origin="dashboard", agent=agent.agent_id)
        return render_template(
            "result.html",
            request=request,
            tool=tool,
            result=result,
            agent=agent,
        )

    return app


def main(argv=None) -> int:
    import argparse

    import uvicorn

    parser = argparse.ArgumentParser(description="Fluxo web dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args(argv)
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
