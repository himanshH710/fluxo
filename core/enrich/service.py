"""Enrichment orchestration: turn alert targets into reputation results."""

from core.enrich import cache
from core.enrich.abuseipdb import lookup_ip
from core.enrich.hashing import sha256_file
from core.enrich.virustotal import lookup_hash

MAX_TARGETS = 3


def enrich_targets(targets: list[dict]) -> list[dict]:
    """targets: [{"kind": "ip"|"file_hash", "value": ...}] -> list of result dicts."""
    results = []
    for target in targets[:MAX_TARGETS]:
        kind, value = target["kind"], target["value"]
        if kind == "ip":
            result = lookup_ip(value)
        elif kind == "file_hash":
            digest = sha256_file(value)
            result = (
                lookup_hash(digest)
                if digest
                else {"status": "unavailable", "reason": "could not read the file"}
            )
        else:
            continue
        results.append({"kind": kind, "target": value, **result})
    return results


def summarize(result: dict) -> str:
    """One readable line for the agent console."""
    status = result.get("status")
    if status == "ok" and result.get("source") == "AbuseIPDB":
        return (
            f"AbuseIPDB: {result['ip']} has {result['abuse_score']}% abuse confidence, "
            f"{result['total_reports']} reports ({result.get('country') or '?'})"
        )
    if status == "ok":
        return (
            f"VirusTotal: {result['malicious']} of {result['engines_total']} engines flag this file "
            f"- {result['verdict']}"
        )
    if status == "not_found":
        return "VirusTotal: this file hash is not known to VirusTotal"
    return f"{result.get('kind', 'lookup')}: {status} - {result.get('reason', '')}".strip(" -")


def usage() -> dict:
    return {
        "abuseipdb_today": cache.calls_today("abuseipdb"),
        "virustotal_today": cache.calls_today("virustotal"),
        "virustotal_last_minute": cache.calls_since("virustotal", 60),
    }
