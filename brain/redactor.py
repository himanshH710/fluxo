"""Replace identifying details with placeholders before text leaves this machine.

Real values live only in this object's memory. The cloud model sees FLX_IP_1,
FLX_USER_1, ... and anything it sends back is translated to real values locally
(restore) before the policy gate ever sees it.
"""

import copy
import getpass
import ipaddress
import os
import re
import socket
from collections import Counter

KINDS = ("USER", "HOST", "NAME", "IP", "PATH", "EMAIL", "SECRET", "MAC")
TOKEN_RE = re.compile(r"FLX_(?:%s)_\d+" % "|".join(KINDS))

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRETS = [
    re.compile(p)
    for p in (
        r"AIza[0-9A-Za-z_\-]{30,}",
        r"AQ\.[A-Za-z0-9_\-]{20,}",
        r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{80}(?![0-9A-Fa-f])",
        r"sk-[A-Za-z0-9_\-]{20,}",
        r"gh[pousr]_[A-Za-z0-9]{30,}",
        r"xox[baprs]-[A-Za-z0-9\-]{10,}",
    )
]
_KEYVAL = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)(\s*[:=]\s*)([^\s,;\"'}]+)"
)
_SEP = r"(?:\\{1,2}|/)"
_SEG = r"[^\\/\s\"'<>|*?,{}\[\]]+"
# Folder names may contain single spaces (they end at a separator); the final name may not.
_PATH = re.compile(
    r"[A-Za-z]:" + _SEP + r"(?:" + _SEG + r"(?: " + _SEG + r")*" + _SEP + r")*(?:" + _SEG + r")?"
)
_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Za-z:])")
_EXT = re.compile(r"\.[A-Za-z0-9]{1,5}$")


class Redactor:
    def __init__(
        self, users=(), hosts=(), names=(), path_mode: str = "full", keep_public_ips: bool = False
    ):
        self.path_mode = path_mode  # "full": hide whole paths; "home": hide only user/host names
        self.keep_public_ips = keep_public_ips
        self._known = []  # (kind, name) longest first
        for kind, values in (("USER", users), ("HOST", hosts), ("NAME", names)):
            for value in values:
                if value and len(value.strip()) >= 3:
                    self._known.append((kind, value.strip()))
        self._known.sort(key=lambda kv: -len(kv[1]))
        self._by_value: dict = {}
        self._by_token: dict = {}
        self._counts: Counter = Counter()

    @classmethod
    def from_environment(cls) -> "Redactor":
        users = {os.getenv("USERNAME", ""), os.getenv("USER", "")}
        try:
            users.add(getpass.getuser())
        except Exception:  # noqa: BLE001  # nosec B110 - intentional silent catch, user may not have a username
            pass
        hosts = {socket.gethostname(), os.getenv("COMPUTERNAME", "")}
        names = [n.strip() for n in os.getenv("FLUXO_REDACT_EXTRA", "").split(",")]
        return cls(
            users=users,
            hosts=hosts,
            names=names,
            path_mode=os.getenv("FLUXO_REDACT_PATHS", "full").lower(),
            keep_public_ips=os.getenv("FLUXO_KEEP_PUBLIC_IPS", "0").lower() in ("1", "true", "yes"),
        )

    # ------------------------------------------------------------ tokens
    def _token(self, kind: str, value: str, ci: bool = False) -> str:
        key = (kind, value.lower() if ci else value)
        token = self._by_value.get(key)
        if token is None:
            self._counts[kind] += 1
            token = f"FLX_{kind}_{self._counts[kind]}"
            self._by_value[key] = token
            self._by_token[token] = value
        return token

    def summary(self) -> dict:
        """How many distinct values were hidden, by kind (never the values)."""
        return dict(self._counts)

    # ------------------------------------------------------------ redact
    def redact(self, text: str) -> str:
        if not text:
            return text
        for pattern in _SECRETS:
            text = pattern.sub(lambda m: self._token("SECRET", m.group(0)), text)
        text = _KEYVAL.sub(self._keyval, text)
        text = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0), ci=True), text)
        if self.path_mode == "full":
            text = _PATH.sub(self._path, text)
        text = _MAC.sub(lambda m: self._token("MAC", m.group(0), ci=True), text)
        text = _IPV6.sub(self._ip, text)
        text = _IPV4.sub(self._ip, text)
        for kind, name in self._known:
            pattern = re.compile(
                r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", re.IGNORECASE
            )
            text = pattern.sub(lambda m, k=kind: self._token(k, m.group(0), ci=True), text)
        return text

    def _keyval(self, m: re.Match) -> str:
        value = m.group(3)
        if TOKEN_RE.fullmatch(value):  # already hidden by an earlier pattern
            return m.group(0)
        return m.group(1) + m.group(2) + self._token("SECRET", value)

    def _path(self, m: re.Match) -> str:
        raw = m.group(0)
        core = raw.rstrip(".:;)")
        tail = raw[len(core) :]
        core = core.replace("\\\\", "\\")  # JSON-escaped and plain forms share one token
        ext_match = _EXT.search(core)
        ext = ext_match.group(0) if ext_match else ""
        base = core[: len(core) - len(ext)] if ext else core
        return self._token("PATH", base) + ext + tail

    def _ip(self, m: re.Match) -> str:
        text = m.group(0)
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text
        if ip.is_loopback or ip.is_unspecified:
            return text
        if self.keep_public_ips and ip.is_global:
            return text
        return self._token("IP", text)

    def redact_obj(self, obj):
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.redact_obj(v) for v in obj]
        return obj

    def redact_messages(self, messages: list[dict]) -> list[dict]:
        """Redacted copy of a conversation. Originals are never modified."""
        out = []
        for message in messages:
            clean = {}
            for key, value in message.items():
                if key.startswith("_"):
                    clean[key] = copy.deepcopy(
                        value
                    )  # already placeholder form; must stay byte-exact
                elif key == "content" and isinstance(value, str):
                    clean[key] = self.redact(value)
                elif key == "tool_calls":
                    clean[key] = self.redact_obj(value)
                else:
                    clean[key] = value
            out.append(clean)
        return out

    # ----------------------------------------------------------- restore
    def restore(self, text: str) -> str:
        if not text:
            return text
        return TOKEN_RE.sub(lambda m: self._by_token.get(m.group(0), m.group(0)), text)

    def restore_obj(self, obj):
        if isinstance(obj, str):
            return self.restore(obj)
        if isinstance(obj, dict):
            return {k: self.restore_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.restore_obj(v) for v in obj]
        return obj
