"""Chooses between the local model and the optional cloud model.

* Local is the default. Cloud is opt-in per session (/cloud on).
* Everything sent to the cloud is redacted first; replies are restored locally.
* Rate limits: minimum gap between calls, a per-session cap, and a cool-down
  with automatic fallback to the local model when the cloud fails.
"""

import time

from brain.providers.base import LLMProvider, LLMReply, ProviderUnavailable
from brain.redactor import Redactor

CLOUD_NOTE = (
    "\n\nNote: identifiers such as FLX_IP_1, FLX_USER_1 or FLX_PATH_1 are placeholders for "
    "private values that were hidden from you. Use them exactly as written, including when "
    "calling tools. Never try to guess the real values."
)


class Router(LLMProvider):
    name = "router"

    def __init__(
        self,
        local,
        cloud=None,
        redactor: Redactor | None = None,
        audit=None,
        min_interval: float = 3.0,
        max_calls: int = 100,
        notify=print,
        clock=time.monotonic,
        sleep=time.sleep,
    ):
        self.local = local
        self.cloud = cloud
        self.redactor = redactor or Redactor()
        self.audit = audit
        self.min_interval = min_interval
        self.max_calls = max_calls
        self.notify = notify
        self._clock = clock
        self._sleep = sleep

        self.use_cloud = False
        self.last_backend = ""
        self.last_outbound: list[dict] | None = None
        self.cloud_calls = 0
        self._last_cloud_call = float("-inf")
        self._cooldown_until = float("-inf")

    def health(self) -> tuple[bool, str]:
        return self.local.health()

    # ------------------------------------------------------------ control
    def enable_cloud(self) -> tuple[bool, str]:
        if self.cloud is None:
            return False, "Cloud model not configured: set GEMINI_API_KEY and GEMINI_MODEL in .env."
        ok, message = self.cloud.health()
        if not ok:
            return False, message
        self.use_cloud = True
        self._cooldown_until = float("-inf")
        return True, "ok"

    def disable_cloud(self) -> None:
        self.use_cloud = False

    # --------------------------------------------------------------- chat
    def chat(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        if self.use_cloud and self.cloud is not None:
            if self.cloud_calls >= self.max_calls:
                self.notify(
                    f"[router] cloud call cap ({self.max_calls}) reached; using the local model."
                )
                self.use_cloud = False
            elif self._clock() < self._cooldown_until:
                pass  # cooling down after a failure: stay local for now
            else:
                try:
                    return self._chat_cloud(messages, tools)
                except RuntimeError as e:
                    delay = 60 if isinstance(e, ProviderUnavailable) else 30
                    self._cooldown_until = self._clock() + delay
                    self.notify(
                        f"[router] cloud unavailable ({e}). Using the local model for the next {delay}s."
                    )

        reply = self.local.chat(messages, tools)
        reply.backend = "local"
        self.last_backend = "local"
        return reply

    def _with_note(self, messages: list[dict]) -> list[dict]:
        copied = [dict(m) for m in messages]
        for message in copied:
            if message.get("role") == "system":
                message["content"] = message.get("content", "") + CLOUD_NOTE
                break
        return copied

    def _chat_cloud(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        wait = self.min_interval - (self._clock() - self._last_cloud_call)
        if wait > 0:
            self._sleep(wait)

        outbound = self.redactor.redact_messages(self._with_note(messages))
        self.last_outbound = outbound
        if self.audit:
            self.audit.log(
                "cloud_request",
                model=getattr(self.cloud, "model", "?"),
                messages=len(outbound),
                hidden_values=self.redactor.summary(),
            )
        self._last_cloud_call = self._clock()
        self.cloud_calls += 1

        reply = self.cloud.chat(outbound, tools)

        # Translate placeholders back to real values, locally.
        reply.text = self.redactor.restore(reply.text)
        for call in reply.tool_calls:
            call.arguments = self.redactor.restore_obj(call.arguments)
        raw = dict(reply.raw_message)
        raw["content"] = reply.text
        raw["tool_calls"] = self.redactor.restore_obj(raw.get("tool_calls") or [])
        reply.raw_message = raw  # "_gemini_parts" deliberately left in placeholder form
        reply.backend = "cloud"
        self.last_backend = "cloud"
        return reply
