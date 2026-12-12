"""Tidy up model-produced tool arguments BEFORE the policy gate validates them.

Small local models often send numbers as text ("50") or fill optional arguments
with empty values. This fixes only those two harmless mistakes. It never adds
or invents values, and the gate still validates everything afterwards.
"""

import re

from brain.tools_schema import TOOLS

_INT_TEXT = re.compile(r"\s*-?\d+\s*")


def coerce_args(tool: str, args: dict) -> dict:
    spec = TOOLS.get(tool)
    if not spec or not isinstance(args, dict):
        return args
    schema = spec["parameters"]
    props = schema.get("properties", {})
    required = set(schema.get("required", []))

    fixed = {}
    for key, value in args.items():
        prop = props.get(key, {})
        if prop.get("type") == "integer":
            if isinstance(value, str) and _INT_TEXT.fullmatch(value):
                value = int(value)
            elif isinstance(value, float) and value.is_integer():
                value = int(value)
        if key not in required and (value is None or value == ""):
            continue
        fixed[key] = value
    return fixed
