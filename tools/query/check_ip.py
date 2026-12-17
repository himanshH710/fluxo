"""Read-only tool: reputation of a public IP address (AbuseIPDB)."""

from core.enrich.abuseipdb import lookup_ip


def check_ip(ip: str) -> dict:
    return lookup_ip(ip)
