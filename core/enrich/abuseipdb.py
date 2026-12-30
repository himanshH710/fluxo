"""IP reputation from AbuseIPDB (free plan: 1,000 checks per day).

Only PUBLIC addresses are ever sent. Private, loopback and reserved ones are
skipped locally. Results are cached for 24 hours.
"""

import ipaddress
import os

import requests

from brain.envfile import looks_like_placeholder
from core.enrich import cache

URL = "https://api.abuseipdb.com/api/v2/check"
TTL_SECONDS = 24 * 3600


def _clean(value, limit: int = 80) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value or ""))[:limit]


def lookup_ip(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return {"status": "error", "reason": "not a valid IP address"}
    if not addr.is_global:
        return {
            "status": "skipped",
            "reason": "private, local or reserved address; not sent to any service",
        }

    key = os.getenv("ABUSEIPDB_API_KEY", "")
    if not key:
        return {"status": "unavailable", "reason": "ABUSEIPDB_API_KEY is not set"}
    if looks_like_placeholder(key):
        return {
            "status": "unavailable",
            "reason": "ABUSEIPDB_API_KEY still contains placeholder text; put the real key in .env",
        }

    cache_key = f"abuseipdb:{addr}"
    hit = cache.get(cache_key, TTL_SECONDS)
    if hit:
        return {**hit, "cached": True}

    cap = int(os.getenv("ENRICH_ABUSEIPDB_DAILY_CAP", "900"))
    if cache.calls_today("abuseipdb") >= cap:
        return {"status": "rate_limited", "reason": f"daily cap of {cap} AbuseIPDB lookups reached"}

    cache.record_call("abuseipdb")
    try:
        r = requests.get(
            URL,
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": str(addr), "maxAgeInDays": 90},
            timeout=15,
        )
    except requests.RequestException as e:
        return {"status": "error", "reason": f"request failed ({type(e).__name__})"}

    if r.status_code == 429:
        return {"status": "rate_limited", "reason": "AbuseIPDB daily limit reached (HTTP 429)"}
    if r.status_code in (401, 403):
        return {
            "status": "error",
            "reason": f"AbuseIPDB rejected the API key (HTTP {r.status_code})",
        }
    if r.status_code != 200:
        return {"status": "error", "reason": f"AbuseIPDB returned HTTP {r.status_code}"}
    try:
        data = r.json().get("data", {})
        result = {
            "status": "ok",
            "source": "AbuseIPDB",
            "ip": str(addr),
            "abuse_score": int(data.get("abuseConfidenceScore", 0)),
            "total_reports": int(data.get("totalReports", 0)),
            "country": _clean(data.get("countryCode")),
            "isp": _clean(data.get("isp")),
            "last_reported": _clean(data.get("lastReportedAt")),
        }
    except (ValueError, TypeError, AttributeError):
        return {"status": "error", "reason": "unexpected response from AbuseIPDB"}
    cache.put(cache_key, result)
    return {**result, "cached": False}
