"""Wrap tool output so the model treats it as data, never as instructions."""

import json

MAX_CHARS = 6000


def wrap_untrusted(tool: str, payload) -> str:
    text = json.dumps(payload, default=str, ensure_ascii=False)
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS] + "...[truncated]"
    # Stop collected data from closing our tag or opening a fake one.
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return f'<untrusted_data tool="{tool}">\n{text}\n</untrusted_data>'
