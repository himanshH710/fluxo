"""Tool definitions the LLM is allowed to call.

This is the single source of truth for tool names and argument schemas.
The LLM only ever sees these definitions; policy/gate.py enforces them.
Every schema sets additionalProperties=False so the model cannot smuggle
in extra arguments.
"""

TOOLS = {
    # ---------- read-only ----------
    "recent_alerts": {
        "description": "List the most recent security alerts, newest first.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "How many alerts to return, as a plain number such as 10. Omit for the default.",
                },
                "min_severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "description": "Only return alerts at or above this level. Omit this argument to include all severities; never pass 'all'.",
                },
            },
            "additionalProperties": False,
        },
    },
    "list_processes": {
        "description": "List running processes, optionally filtered by name.",
        "parameters": {
            "type": "object",
            "properties": {
                "name_contains": {
                    "type": "string",
                    "maxLength": 64,
                    "description": "Only return processes whose name contains this text. Omit to list all.",
                },
            },
            "additionalProperties": False,
        },
    },
    "check_hash": {
        "description": "Look up reputation for a SHA-256 file hash.",
        "parameters": {
            "type": "object",
            "properties": {
                "sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"},
            },
            "required": ["sha256"],
            "additionalProperties": False,
        },
    },
    # ---------- reversible (needs confirmation) ----------
    "block_ip": {
        "description": "Block a public IP address at the host firewall.",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "maxLength": 45},
                "reason": {"type": "string", "maxLength": 200},
            },
            "required": ["ip"],
            "additionalProperties": False,
        },
    },
    "quarantine_file": {
        "description": "Move a file into the quarantine folder.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "maxLength": 260},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    # ---------- disruptive (needs confirmation + PIN) ----------
    "kill_process": {
        "description": "Terminate a process by PID.",
        "parameters": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "minimum": 1},
            },
            "required": ["pid"],
            "additionalProperties": False,
        },
    },
}


def to_ollama() -> list[dict]:
    """Tool list in the OpenAI-style format Ollama expects."""
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": spec["description"],
                "parameters": spec["parameters"],
            },
        }
        for name, spec in TOOLS.items()
    ]


def to_gemini() -> list[dict]:
    """Tool list as Gemini function declarations."""
    return [
        {
            "function_declarations": [
                {
                    "name": name,
                    "description": spec["description"],
                    "parameters": spec["parameters"],
                }
                for name, spec in TOOLS.items()
            ]
        }
    ]
