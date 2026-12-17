"""Read-only tool: reputation of a SHA-256 file hash (VirusTotal)."""

from core.enrich.virustotal import lookup_hash


def check_hash(sha256: str) -> dict:
    return lookup_hash(sha256)
