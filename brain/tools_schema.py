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
        "description": "Look up a SHA-256 file hash on VirusTotal (how many antivirus engines flag it).",
        "parameters": {
            "type": "object",
            "properties": {
                "sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"},
            },
            "required": ["sha256"],
            "additionalProperties": False,
        },
    },
    "check_ip": {
        "description": "Look up the abuse reputation of a PUBLIC IP address (AbuseIPDB). Private and local addresses are never checked.",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {
                    "type": "string",
                    "maxLength": 45,
                    "description": "A public IPv4 or IPv6 address.",
                },
            },
            "required": ["ip"],
            "additionalProperties": False,
        },
    },
    "recent_incidents": {
        "description": "List the ranked incident queue (alerts grouped into incidents with a priority P1 to P4). Use this first for 'what is going on' or 'what should I look at first'.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "description": "How many incidents to return, such as 5.",
                },
                "min_priority": {
                    "type": "string",
                    "enum": ["P1", "P2", "P3", "P4"],
                    "description": "Only incidents at this priority or higher. Omit for all.",
                },
                "status": {
                    "type": "string",
                    "enum": ["open", "investigating", "closed"],
                    "description": "Omit to list open and investigating incidents.",
                },
            },
            "additionalProperties": False,
        },
    },
    "get_incident": {
        "description": "Full detail of one incident: timeline of alerts, why it has its priority, entities and suggested next steps.",
        "parameters": {
            "type": "object",
            "properties": {
                "incident_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The number in an id like INC-12 (use 12).",
                },
            },
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    # ---------- reversible (needs confirmation) ----------
    "block_ip": {
        "description": "Block a public IP address in the Windows Firewall (both directions). The user must confirm. Undo with unblock_ip.",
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
        "description": "Move a file from the watched folder into quarantine, renamed so it cannot run. The user must confirm. Undo with restore_file.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "maxLength": 260},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    "unblock_ip": {
        "description": "Remove the firewall block that Fluxo created for an IP address.",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string", "maxLength": 45, "description": "The blocked IP address."},
            },
            "required": ["ip"],
            "additionalProperties": False,
        },
    },
    "restore_file": {
        "description": "Restore a quarantined file to where it came from, using the action id from recent_actions.",
        "parameters": {
            "type": "object",
            "properties": {
                "action_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Journal id of the quarantine action.",
                },
            },
            "required": ["action_id"],
            "additionalProperties": False,
        },
    },
    "recent_actions": {
        "description": "List response actions Fluxo has taken (blocks, quarantines, stopped processes) with their ids and status.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "description": "How many to return, such as 10.",
                },
            },
            "additionalProperties": False,
        },
    },
    "update_incident": {
        "description": "Set an incident's status to open, investigating or closed. The user must confirm.",
        "parameters": {
            "type": "object",
            "properties": {
                "incident_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "The number in an id like INC-12 (use 12).",
                },
                "status": {"type": "string", "enum": ["open", "investigating", "closed"]},
            },
            "required": ["incident_id", "status"],
            "additionalProperties": False,
        },
    },
    # ---------- disruptive (needs confirmation + PIN) ----------
    "kill_process": {
        "description": "Stop a running process by PID. Needs the user to confirm and enter a PIN. Cannot be undone.",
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
