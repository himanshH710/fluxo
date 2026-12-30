"""Manage agents on the server machine (there is deliberately no network endpoint for this).

python -m server.admin create-agent --name lab-pc --host PC-LAB --scopes ingest
python -m server.admin create-agent --name viewer --host any --scopes read
python -m server.admin list-agents
python -m server.admin revoke-agent --id agt_0123456789ab
"""

import argparse
import os
from datetime import datetime
from pathlib import Path

from brain.envfile import load_env
from core.store.db import PROJECT_ROOT, list_agents, revoke_agent
from policy.audit import AuditLog
from server.auth import register_agent


def _audit() -> AuditLog:
    return AuditLog(
        Path(os.getenv("FLUXO_SERVER_AUDIT", PROJECT_ROOT / "logs" / "server_audit.jsonl"))
    )


def _when(ts) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "never"


def main(argv=None) -> int:
    load_env()
    parser = argparse.ArgumentParser(description="Fluxo server administration")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-agent")
    create.add_argument("--name", required=True)
    create.add_argument(
        "--host",
        required=True,
        help="computer name the agent reports (events from other names are rejected)",
    )
    create.add_argument("--scopes", default="ingest", help="comma separated: ingest, read")
    sub.add_parser("list-agents")
    revoke = sub.add_parser("revoke-agent")
    revoke.add_argument("--id", required=True)
    args = parser.parse_args(argv)

    if args.command == "create-agent":
        try:
            agent_id, token = register_agent(
                args.name, args.host, tuple(s.strip() for s in args.scopes.split(",") if s.strip())
            )
        except ValueError as e:
            print(f"Error: {e}")
            return 2
        _audit().log(
            "agent_created", agent=agent_id, name=args.name, host=args.host, scopes=args.scopes
        )
        print(f"Created agent {agent_id} ({args.name}) for host {args.host}.")
        print("Token (shown ONLY now; store it somewhere safe, it cannot be recovered):")
        print(f"  {token}")
        return 0
    if args.command == "list-agents":
        rows = list_agents()
        for r in rows:
            state = "REVOKED" if r["revoked"] else "active"
            print(
                f"{r['agent_id']}  {state:<8} {r['name']:<20} host={r['host']:<20} scopes={r['scopes']:<12} last seen {_when(r['last_seen'])}"
            )
        if not rows:
            print("No agents yet.")
        return 0
    if revoke_agent(args.id):
        _audit().log("agent_revoked", agent=args.id)
        print(f"Revoked {args.id}. Its token stops working immediately.")
        return 0
    print("No agent with that id.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
