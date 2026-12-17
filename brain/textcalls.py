"""Small local models sometimes write a tool call as plain JSON text instead of
making a real tool call. Recover that ONLY when the whole reply is exactly one
JSON object naming a tool we offered. The policy gate still validates everything."""

import json
import re

from brain.providers.base import ToolCall

_FENCE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL)
_ALLOWED_KEYS = {"name", "parameters", "arguments"}


def extract_text_tool_call(text: str, exposed: set[str]) -> ToolCall | None:
    if not text:
        return None
    body = text.strip()
    fenced = _FENCE.match(body)
    if fenced:
        body = fenced.group(1).strip()
    if not (body.startswith("{") and body.endswith("}")):
        return None
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not set(obj) <= _ALLOWED_KEYS:
        return None
    name = obj.get("name")
    arguments = obj.get("parameters", obj.get("arguments", {}))
    if name not in exposed or not isinstance(arguments, dict):
        return None
    return ToolCall(name=name, arguments=arguments)
