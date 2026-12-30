"""Fluxo web dashboard.

A browser-based interface on top of the same tools, policy gate, and store
used by the CLI. Runs as a separate FastAPI app on port 5000 by default:

    python -m web.app --port 5000

Authentication: same bearer tokens as the ingest API. Paste your agent token
on the login page; it's stored in a session cookie and sent with every request.
"""

import secrets
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.status import HTTP_303_SEE_OTHER

from core.detection.incidents import current_incidents, incident_detail
from core.playbooks import find_matching_playbooks, load_playbooks, run_playbook
from core.store.db import get_actions
from policy.audit import AuditLog
from policy.gate import PolicyGate, TIER_RULES
from server.auth import Agent, authenticate, hash_token
from tools.query.recent_alerts import recent_alerts
from tools.registry import REGISTRY, DESCRIBERS

TEMPLATES = Path(__file__).with_name("templates")


@dataclass
class DashboardConfig:
    audit_path: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent / "logs" / "dashboard_audit.jsonl")
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    session_max_age: int = 8 * 3600  # 8 hours


def create_app(config: DashboardConfig | None = None) -> FastAPI:
    cfg = config or DashboardConfig()
    app = FastAPI(title="Fluxo Dashboard", version="0.1")
    app.add_middleware(SessionMiddleware, secret_key=cfg.secret_key, max_age=cfg.session_max_age)
    audit = AuditLog(cfg.audit_path)
    gate = PolicyGate(audit=audit)
    templates = Jinja2Templates(directory=str(TEMPLATES))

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
        return templates.TemplateResponse("login.html", {"request": request, "error": None})

    @app.post("/login")
    def login(request: Request, token: str = Form(...)):
        agent = authenticate(token)
        if agent is None:
            return templates.TemplateResponse(
                "login.html", {"request": request, "error": "invalid or revoked token"}, status_code=401
            )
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
    def root(request: Request):
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)

    @app.get("/incidents", response_class=HTMLResponse)
    def incidents_page(
        request: Request,
        min_priority: str = Query("P4", pattern="^P[1-4]$"),
        status: str = Query("", pattern="^(|open|investigating|closed)$"),
        agent=Depends(require_agent),
    ):
        incidents = recent_incidents(limit=50, min_priority=min_priority, status=status)
        return templates.TemplateResponse(
            "incidents.html",
            {
                "request": request,
                "incidents": incidents,
                "min_priority": min_priority,
                "status": status,
                "agent": agent,
            },
        )

    @app.get("/incidents/{incident_id}", response_class=HTMLResponse)
    def incident_page(request: Request, incident_id: int, agent=Depends(require_agent)):
        found = incident_detail(incident_id)
        if found.get("status") == "error":
            raise HTTPException(404, found["reason"])
        return templates.TemplateResponse(
            "incident.html",
            {"request": request, "incident": found, "agent": agent},
        )

    @app.get("/actions", response_class=HTMLResponse)
    def actions_page(request: Request, agent=Depends(require_agent)):
        rows = get_actions(limit=50)
        tiers = {name: tier for name, tier in TIER_RULES.items()}
        return templates.TemplateResponse(
            "actions.html",
            {"request": request, "actions": rows, "tiers": tiers, "agent": agent},
        )

    @app.get("/journal", response_class=HTMLResponse)
    def journal_page(request: Request, agent=Depends(require_agent)):
        rows = get_actions(limit=100)
        return templates.TemplateResponse(
            "journal.html", {"request": request, "actions": rows, "agent": agent}
        )

    @app.get("/playbooks", response_class=HTMLResponse)
    def playbooks_page(request: Request, agent=Depends(require_agent)):
        playbooks = load_playbooks()
        incidents = current_incidents(days=7)
        return templates.TemplateResponse(
            "playbooks.html",
            {"request": request, "playbooks": playbooks, "incidents": incidents, "agent": agent},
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

        # Run the playbook for each match
        from brain.tools_schema import to_ollama

        results = []
        for alert, inc in pb_matches:
            presults = run_playbook(
                pb, alert, inc, gate,
                confirm_fn=lambda text: True,  # auto-confirm for dashboard (user already confirmed by clicking run)
                ask_pin_fn=lambda: "",
                registry=REGISTRY,
            )
            results.append({"incident": inc["id"], "alert": alert["rule"], "results": presults})

        return templates.TemplateResponse(
            "playbook_result.html",
            {"request": request, "playbook": pb, "results": results, "agent": agent},
        )

    # ------------------------------------------------------------------ action approval
    @app.post("/actions/{tool}/confirm", response_class=HTMLResponse)
    def confirm_action(
        request: Request,
        tool: str,
        agent: Agent = Depends(require_agent),
    ):
        """Show the confirmation page for a proposed action. The actual args
        are passed as query parameters by the calling page."""
        args = {}
        for key, value in request.query_params.items():
            args[key] = value

        decision = gate.evaluate(tool, args)
        if not decision.allowed:
            return templates.TemplateResponse(
                "error.html",
                {
                    "request": request,
                    "message": f"Action denied: {decision.reason}",
                    "agent": agent,
                },
                status_code=403,
            )

        needs_pin = decision.needs_pin
        confirmation_text = gate._confirmation_text(tool, args)

        return templates.TemplateResponse(
            "confirm.html",
            {
                "request": request,
                "tool": tool,
                "args": args,
                "confirmation_text": confirmation_text,
                "tier": decision.tier,
                "needs_confirm": decision.needs_confirm,
                "needs_pin": needs_pin,
                "agent": agent,
            },
        )

    @app.post("/actions/{tool}/execute", response_class=HTMLResponse)
    async def execute_action(
        request: Request,
        tool: str,
        agent: Agent = Depends(require_agent),
    ):
        """Execute a confirmed action. Form data contains the tool arguments
        plus 'confirm' (y/n) and optionally 'pin'."""
        form = await request.form()
        args = {k: v for k, v in form.items() if k not in ("confirm", "pin")}

        decision = gate.evaluate(tool, args)
        if not decision.allowed:
            return templates.TemplateResponse(
                "error.html",
                {
                    "request": request,
                    "message": f"Action denied: {decision.reason}",
                    "agent": agent,
                },
                status_code=403,
            )

        if decision.needs_confirm and form.get("confirm") != "y":
            return templates.TemplateResponse(
                "error.html",
                {"request": request, "message": "Action not confirmed", "agent": agent},
                status_code=400,
            )

        if decision.needs_pin:
            pin_error = gate._pin_step(lambda: str(form.get("pin", "")))
            if pin_error:
                return templates.TemplateResponse(
                    "error.html",
                    {"request": request, "message": f"PIN error: {pin_error}", "agent": agent},
                    status_code=403,
                )

        fn = REGISTRY.get(tool)
        if fn is None:
            return templates.TemplateResponse(
                "error.html",
                {"request": request, "message": f"tool '{tool}' not implemented", "agent": agent},
                status_code=500,
            )

        try:
            result = fn(**args)
        except Exception as e:  # noqa: BLE001
            audit.log("error", tool=tool, args=args, error=repr(e))
            return templates.TemplateResponse(
                "error.html",
                {"request": request, "message": f"tool error: {e}", "agent": agent},
                status_code=500,
            )

        audit.log("executed", tool=tool, args=args, origin="dashboard", agent=agent.agent_id)
        return templates.TemplateResponse(
            "result.html",
            {"request": request, "tool": tool, "result": result, "agent": agent},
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
