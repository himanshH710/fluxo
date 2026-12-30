"""Agent tokens. Only the SHA-256 hash of a token is stored; the token itself is shown once at creation."""

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass

from core.store import db

SCOPES = {"ingest", "read"}
_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


@dataclass(frozen=True)
class Agent:
    agent_id: str
    name: str
    host: str
    scopes: frozenset


def new_token() -> str:
    return "fx_" + secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def register_agent(name: str, host: str, scopes: tuple[str, ...] = ("ingest",)) -> tuple[str, str]:
    """Create an agent; returns (agent_id, token). The token cannot be recovered later."""
    if not _NAME.match(name):
        raise ValueError(
            "name may contain letters, digits, dot, dash and underscore (1 to 64 characters)"
        )
    if not host.strip() or len(host) > 255 or not host.isprintable():
        raise ValueError(
            "host must be the computer name the agent reports (1 to 255 printable characters)"
        )
    unknown = set(scopes) - SCOPES
    if unknown or not scopes:
        raise ValueError(f"scopes must be a non-empty subset of {sorted(SCOPES)}")
    agent_id, token = "agt_" + uuid.uuid4().hex[:12], new_token()
    db.create_agent(agent_id, name, host.strip(), ",".join(sorted(set(scopes))), hash_token(token))
    return agent_id, token


def authenticate(token: str) -> Agent | None:
    """The agent for a valid, non-revoked token, otherwise None."""
    if not token.startswith("fx_") or len(token) > 200:
        return None
    digest = hash_token(token)
    row = db.find_agent_by_token_hash(digest)
    if row is None or row["revoked"] or not hmac.compare_digest(row["token_hash"], digest):
        return None
    return Agent(row["agent_id"], row["name"], row["host"], frozenset(row["scopes"].split(",")))
