"""Ollama backend: runs a local model, nothing leaves your machine."""

import json
import os

import requests

from brain.providers.base import LLMProvider, LLMReply, ToolCall


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(
        self,
        host: str | None = None,
        model: str | None = None,
        timeout: int = 300,
        options: dict | None = None,
    ):
        self.host = (host or os.getenv("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.model = model or os.getenv("OLLAMA_MODEL", "llama3.2")
        self.timeout = timeout
        self.options = options or {}

    def health(self) -> tuple[bool, str]:
        try:
            r = requests.get(f"{self.host}/api/tags", timeout=5)
            r.raise_for_status()
        except requests.RequestException as e:
            return False, (
                f"Cannot reach Ollama at {self.host} ({e}). "
                "Start it by opening the Ollama app, or run: ollama serve"
            )
        installed = [m.get("name", "") for m in r.json().get("models", [])]
        wanted = self.model.split(":")[0]
        if not any(n == self.model or n.split(":")[0] == wanted for n in installed):
            return False, f"Model '{self.model}' is not installed. Run: ollama pull {self.model}"
        return True, "ok"

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        # Keys starting with "_" are private bookkeeping (e.g. Gemini parts); never send them.
        clean = [{k: v for k, v in m.items() if not k.startswith("_")} for m in messages]
        payload = {"model": self.model, "messages": clean, "stream": False}
        if self.options:
            payload["options"] = self.options
        if tools:
            payload["tools"] = tools
        try:
            r = requests.post(f"{self.host}/api/chat", json=payload, timeout=self.timeout)
            r.raise_for_status()
        except requests.RequestException as e:
            raise RuntimeError(f"Ollama request failed: {e}") from e

        msg = r.json().get("message", {})
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            calls.append(ToolCall(name=fn.get("name", ""), arguments=args))
        return LLMReply(text=msg.get("content") or "", tool_calls=calls, raw_message=msg)
