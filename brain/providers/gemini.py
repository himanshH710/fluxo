"""Gemini backend (Google AI Studio API, free tier friendly).

The Router only ever hands this class REDACTED messages. Notes from Google's
docs that this code follows:
  * Gemini 3-family models return a "thought signature" on function calls; the
    exact response parts must be replayed unmodified on the next request, so we
    keep them in the private "_gemini_parts" field of each assistant message.
  * History that did not come from Gemini (e.g. written by the local model)
    gets the documented placeholder signature instead.

List the models your key can use:  python -m brain.providers.gemini --list
"""

import os
import sys

import requests

from brain.envfile import load_env, looks_like_placeholder
from brain.providers.base import LLMProvider, LLMReply, ProviderUnavailable, ToolCall

BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
PLACEHOLDER_SIGNATURE = "skip_thought_signature_validator"
_SCHEMA_KEYS = {"description", "enum", "required"}


def to_gemini_schema(schema: dict) -> dict:
    """Keep only the schema features Gemini accepts. The policy gate still enforces the rest."""
    out = {"type": str(schema.get("type", "object")).upper()}
    for key in _SCHEMA_KEYS:
        if key in schema:
            out[key] = schema[key]
    if "properties" in schema:
        out["properties"] = {
            name: to_gemini_schema(sub) for name, sub in schema["properties"].items()
        }
    if "items" in schema:
        out["items"] = to_gemini_schema(schema["items"])
    return out


def convert_messages(messages: list[dict]) -> tuple[str, list[dict]]:
    """Fluxo conversation -> (system text, Gemini contents)."""
    system_parts: list[str] = []
    contents: list[dict] = []
    pending: list[dict] = []  # consecutive tool results are sent together in one turn

    def flush():
        if pending:
            contents.append({"role": "user", "parts": list(pending)})
            pending.clear()

    for message in messages:
        role = message.get("role")
        if role == "tool":
            pending.append(
                {
                    "functionResponse": {
                        "name": message.get("tool_name") or "tool",
                        "response": {"result": message.get("content", "")},
                    }
                }
            )
            continue
        flush()
        if role == "system":
            system_parts.append(message.get("content", ""))
        elif role == "user":
            contents.append({"role": "user", "parts": [{"text": message.get("content", "")}]})
        elif role == "assistant":
            parts = message.get("_gemini_parts")
            if parts is None:
                parts = []
                if message.get("content"):
                    parts.append({"text": message["content"]})
                first_call = True
                for call in message.get("tool_calls") or []:
                    fn = call.get("function", {})
                    part = {
                        "functionCall": {
                            "name": fn.get("name", ""),
                            "args": fn.get("arguments") or {},
                        }
                    }
                    if first_call:
                        part["thoughtSignature"] = PLACEHOLDER_SIGNATURE
                        first_call = False
                    parts.append(part)
            if parts:
                contents.append({"role": "model", "parts": parts})
    flush()
    return "\n\n".join(p for p in system_parts if p), contents


def _error_text(response) -> str:
    try:
        return str(response.json().get("error", {}).get("message", ""))[:300]
    except ValueError:
        return response.text[:300]


class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(self, api_key: str | None = None, model: str | None = None, timeout: int = 90):
        self.api_key = api_key or os.getenv("GEMINI_API_KEY", "")
        self.model = model or os.getenv("GEMINI_MODEL", "")
        self.timeout = timeout

    def _headers(self) -> dict:
        return {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}

    def health(self) -> tuple[bool, str]:
        if not self.api_key:
            return False, "GEMINI_API_KEY is not set (put it in the .env file)."
        if looks_like_placeholder(self.api_key):
            return (
                False,
                "GEMINI_API_KEY still contains placeholder text; put the real key in .env.",
            )
        if not self.model:
            return False, "GEMINI_MODEL is not set. Run: python -m brain.providers.gemini --list"
        try:
            r = requests.get(f"{BASE_URL}/models/{self.model}", headers=self._headers(), timeout=15)
        except requests.RequestException as e:
            return False, f"Cannot reach the Gemini API: {e}"
        if r.status_code == 200:
            return True, "ok"
        if r.status_code in (400, 401, 403):
            return False, f"Gemini rejected the API key (HTTP {r.status_code}): {_error_text(r)}"
        if r.status_code == 404:
            return (
                False,
                f"Model '{self.model}' not found. Run: python -m brain.providers.gemini --list",
            )
        return False, f"Gemini check failed (HTTP {r.status_code}): {_error_text(r)}"

    def chat(self, messages: list[dict], tools: list[dict]) -> LLMReply:
        system, contents = convert_messages(messages)
        body: dict = {"contents": contents, "generationConfig": {"temperature": 0.2}}
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            body["tools"] = [
                {
                    "function_declarations": [
                        {
                            "name": t["function"]["name"],
                            "description": t["function"]["description"],
                            "parameters": to_gemini_schema(t["function"]["parameters"]),
                        }
                        for t in tools
                    ]
                }
            ]
        try:
            r = requests.post(
                f"{BASE_URL}/models/{self.model}:generateContent",
                headers=self._headers(),
                json=body,
                timeout=self.timeout,
            )
        except requests.RequestException as e:
            raise ProviderUnavailable(f"Gemini request failed: {e}") from e
        if r.status_code == 429:
            raise ProviderUnavailable("Gemini rate limit or daily quota reached (HTTP 429)")
        if r.status_code >= 500:
            raise ProviderUnavailable(f"Gemini service error (HTTP {r.status_code})")
        if r.status_code != 200:
            raise RuntimeError(
                f"Gemini rejected the request (HTTP {r.status_code}): {_error_text(r)}"
            )
        return self._parse(r.json())

    @staticmethod
    def _parse(data: dict) -> LLMReply:
        candidates = data.get("candidates") or []
        if not candidates:
            reason = (data.get("promptFeedback") or {}).get("blockReason", "no candidates returned")
            text = f"(Gemini returned no answer: {reason})"
            return LLMReply(text, [], {"role": "assistant", "content": text}, backend="gemini")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if "text" in p and not p.get("thought"))
        calls = [
            ToolCall(p["functionCall"]["name"], p["functionCall"].get("args") or {})
            for p in parts
            if "functionCall" in p
        ]
        raw = {
            "role": "assistant",
            "content": text,
            "tool_calls": [{"function": {"name": c.name, "arguments": c.arguments}} for c in calls],
        }
        if parts:
            raw["_gemini_parts"] = parts  # kept exactly as returned (thought signatures)
        return LLMReply(text, calls, raw, backend="gemini")


def _list_models() -> int:
    load_env()
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        print("GEMINI_API_KEY is not set. Put it in the .env file first.")
        return 1
    names, token = [], None
    while True:
        params = {"pageSize": 100, **({"pageToken": token} if token else {})}
        try:
            r = requests.get(
                f"{BASE_URL}/models", headers={"x-goog-api-key": key}, params=params, timeout=20
            )
        except requests.RequestException as e:
            print(f"Request failed: {e}")
            return 1
        if r.status_code != 200:
            print(f"HTTP {r.status_code}: {_error_text(r)}")
            return 1
        data = r.json()
        for m in data.get("models", []):
            if (
                "generateContent" in m.get("supportedGenerationMethods", [])
                and "gemini" in m["name"]
            ):
                names.append(m["name"].removeprefix("models/"))
        token = data.get("nextPageToken")
        if not token:
            break
    print("Models that support generateContent for your key:")
    for name in sorted(names):
        print(f"  {name}")
    print(
        "\nPut your choice in .env as GEMINI_MODEL=<name>. Flash or Flash-Lite names are usually the cheapest."
    )
    return 0


if __name__ == "__main__":
    if "--list" in sys.argv:
        raise SystemExit(_list_models())
    print("Usage: python -m brain.providers.gemini --list")
