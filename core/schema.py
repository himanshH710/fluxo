"""The normalized event format Fluxo agents send to the server.

Field names follow the Elastic Common Schema (ECS) where a natural field exists
(event.category, host.name, process.executable, source.ip, user.name, file.path ...).
Anything without an ECS home goes in the `fluxo` extension bag. Conversion to and from
the internal event dictionaries used by the detection engine is LOSSLESS, so the engine
did not have to change: this module is the boundary between the wire format and the core.
"""

import datetime as dt
import ipaddress
import re
import uuid
from typing import Literal, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1"
Scalar = Union[str, int, float, bool, None]
_KEY = re.compile(r"^[a-z0-9_]{1,40}$")
_SHA = re.compile(r"^[0-9a-f]{16,64}$")


def _printable(value: str) -> str:
    if not all(ch.isprintable() for ch in value):
        raise ValueError("control characters are not allowed")
    return value


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EventMeta(_Strict):
    kind: Literal["event"] = "event"
    category: Literal["process", "network", "authentication", "file", "registry", "host"]
    type: Literal["start", "creation", "change", "deletion", "info"]
    action: str = Field(pattern=r"^[a-z_]{1,40}$")
    outcome: Literal["success", "failure"] | None = None


class Host(_Strict):
    name: str = Field(min_length=1, max_length=255)
    _ok = field_validator("name")(_printable)


class Process(_Strict):
    name: str | None = Field(default=None, min_length=1, max_length=260)
    pid: int | None = Field(default=None, ge=0, le=4_194_304)
    executable: str | None = Field(default=None, min_length=1, max_length=1024)
    _ok = field_validator("name", "executable")(lambda v: v if v is None else _printable(v))


class User(_Strict):
    name: str = Field(min_length=1, max_length=256)
    _ok = field_validator("name")(_printable)


class FileInfo(_Strict):
    path: str | None = Field(default=None, min_length=1, max_length=1024)
    directory: str | None = Field(default=None, min_length=1, max_length=1024)
    sha256: str | None = None
    _ok = field_validator("path", "directory")(lambda v: v if v is None else _printable(v))

    @field_validator("sha256")
    @classmethod
    def _hash(cls, v):
        if v is not None and not _SHA.match(v):
            raise ValueError("sha256 must be 16 to 64 lower-case hex characters")
        return v


class Endpoint(_Strict):
    ip: str | None = None
    port: int | None = Field(default=None, ge=0, le=65535)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v):
        if v is not None:
            ipaddress.ip_address(v)
        return v


class Registry(_Strict):
    path: str | None = Field(default=None, min_length=1, max_length=512)
    value: str | None = Field(default=None, min_length=1, max_length=260)
    _ok = field_validator("path", "value")(lambda v: v if v is None else _printable(v))


class NormalizedEvent(_Strict):
    event_id: uuid.UUID
    timestamp: dt.datetime = Field(alias="@timestamp")
    event: EventMeta
    host: Host
    process: Process | None = None
    user: User | None = None
    file: FileInfo | None = None
    source: Endpoint | None = None
    destination: Endpoint | None = None
    registry: Registry | None = None
    fluxo: dict[str, Scalar] = Field(default_factory=dict)
    schema_version: Literal["1"] = SCHEMA_VERSION

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, populate_by_name=True)

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v):
        if v.tzinfo is None:
            raise ValueError(
                "timestamp must include a time zone (use UTC, for example 2026-12-23T10:00:00Z)"
            )
        return v.astimezone(dt.UTC)

    @field_validator("fluxo")
    @classmethod
    def _bag(cls, v):
        if len(v) > 24:
            raise ValueError("at most 24 extension fields")
        for key, value in v.items():
            if not _KEY.match(key):
                raise ValueError(f"extension field name '{key}' must match [a-z0-9_]{{1,40}}")
            if isinstance(value, str):
                if len(value) > 500:
                    raise ValueError(f"extension field '{key}' is longer than 500 characters")
                _printable(value)
        return v


# internal event type -> (ECS category, ECS type, outcome, {internal field: ECS path})
MAPPING = {
    "process_start": (
        "process",
        "start",
        None,
        {
            "pid": "process.pid",
            "name": "process.name",
            "exe": "process.executable",
            "user": "user.name",
        },
    ),
    "listen_port_new": (
        "network",
        "start",
        None,
        {"process": "process.name", "address": "source.ip", "port": "source.port"},
    ),
    "failed_logon": (
        "authentication",
        "start",
        "failure",
        {"user": "user.name", "ip": "source.ip"},
    ),
    "file_created": (
        "file",
        "creation",
        None,
        {"root": "file.directory", "path": "file.path", "sha256": "file.sha256"},
    ),
    "file_modified": (
        "file",
        "change",
        None,
        {"root": "file.directory", "path": "file.path", "sha256": "file.sha256"},
    ),
    "file_deleted": (
        "file",
        "deletion",
        None,
        {"root": "file.directory", "path": "file.path", "sha256": "file.sha256"},
    ),
    "startup_entry_new": (
        "registry",
        "creation",
        None,
        {"location": "registry.path", "name": "registry.value", "target": "process.executable"},
    ),
    "usb_device_new": ("host", "info", None, {}),
    "outbound_spike": ("network", "info", None, {}),
    "suricata_alert": (
        "network",
        "info",
        None,
        {
            "src_ip": "source.ip",
            "src_port": "source.port",
            "dst_ip": "destination.ip",
            "dst_port": "destination.port",
        },
    ),
}
KNOWN_ACTIONS = set(MAPPING)
_SECTION_MODELS = {
    "process": Process,
    "user": User,
    "file": FileInfo,
    "source": Endpoint,
    "destination": Endpoint,
    "registry": Registry,
}


def _fits(section: str, name: str, value) -> bool:
    """Would this value be accepted by the ECS field? If not, it travels in the fluxo bag instead."""
    if value is None or value == "":
        return False
    try:
        _SECTION_MODELS[section].model_validate({name: value})
    except Exception:  # noqa: BLE001 - any validation failure means "use the bag"
        return False
    return True


def to_normalized(event: dict, event_id: str | None = None) -> dict:
    """Internal event {ts, type, host, data} -> normalized JSON-ready dict."""
    category, etype, outcome, fields = MAPPING[event["type"]]
    sections: dict[str, dict] = {}
    bag: dict[str, Scalar] = {}
    for key, value in event["data"].items():
        target = fields.get(key)
        if target:
            section, name = target.split(".")
            if _fits(section, name, value):
                sections.setdefault(section, {})[name] = value
                continue
        bag[key] = value
    meta = {"kind": "event", "category": category, "type": etype, "action": event["type"]}
    if outcome:
        meta["outcome"] = outcome
    timestamp = (
        dt.datetime.fromtimestamp(event["ts"], dt.UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
    body = {
        "event_id": event_id or str(uuid.uuid4()),
        "@timestamp": timestamp,
        "event": meta,
        "host": {"name": event["host"]},
        **sections,
        "schema_version": SCHEMA_VERSION,
    }
    if bag:
        body["fluxo"] = bag
    return body


def from_normalized(raw: dict | NormalizedEvent) -> dict:
    """Normalized event -> internal event dict used by the detection engine."""
    event = raw if isinstance(raw, NormalizedEvent) else NormalizedEvent.model_validate(raw)
    action = event.event.action
    if action not in MAPPING:
        raise ValueError(f"unknown event action '{action}'")
    data: dict = {}
    for internal, target in MAPPING[action][3].items():
        section, name = target.split(".")
        part = getattr(event, section)
        value = getattr(part, name) if part is not None else None
        if value is not None:
            data[internal] = value
    data.update(event.fluxo)
    return {
        "ts": event.timestamp.timestamp(),
        "type": action,
        "host": event.host.name,
        "data": data,
    }
