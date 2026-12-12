"""Maps tool names to Python functions. Only tools listed here are exposed to the LLM."""

from tools.query.list_processes import list_processes
from tools.query.recent_alerts import recent_alerts

REGISTRY = {
    "recent_alerts": recent_alerts,
    "list_processes": list_processes,
}
