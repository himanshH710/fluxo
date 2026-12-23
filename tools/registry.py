"""Maps tool names to Python functions. Only tools listed here are exposed to the LLM."""

from tools.query.check_hash import check_hash
from tools.query.check_ip import check_ip
from tools.query.list_processes import list_processes
from tools.query.recent_actions import recent_actions
from tools.query.recent_alerts import recent_alerts
from tools.query.recent_incidents import get_incident, recent_incidents
from tools.response.firewall import block_ip, describe_block, unblock_ip
from tools.response.kill_process import describe_kill, kill_process
from tools.response.quarantine import quarantine_file, restore_file
from tools.response.update_incident import update_incident

REGISTRY = {
    # read-only
    "recent_alerts": recent_alerts,
    "list_processes": list_processes,
    "check_ip": check_ip,
    "check_hash": check_hash,
    "recent_actions": recent_actions,
    "recent_incidents": recent_incidents,
    "get_incident": get_incident,
    # response (the policy gate asks the human first)
    "block_ip": block_ip,
    "unblock_ip": unblock_ip,
    "quarantine_file": quarantine_file,
    "restore_file": restore_file,
    "update_incident": update_incident,
    "kill_process": kill_process,
}

# Extra facts shown in the confirmation prompt, computed by Fluxo (not by the AI).
DESCRIBERS = {
    "kill_process": describe_kill,
    "block_ip": describe_block,
}
