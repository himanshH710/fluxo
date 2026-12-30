"""File-hash reputation from VirusTotal's public API.

Free limits: 4 requests per minute and 500 per day. Only the SHA-256 hash is
sent, never the file. The public API is for personal, non-commercial use.
Found results are cached 24 hours; "not found" is cached 1 hour (new files get added).
"""

import os
import re

import requests

from brain.envfile import looks_like_placeholder
from core.enrich import cache

URL = "https://www.virustotal.com/api/v3/files/{}"
_SHA256 = re.compile(r"^[A-Fa-f0-9]{64}$")
TTL_SECONDS = 24 * 3600
NOT_FOUND_TTL_SECONDS = 3600
PER_MINUTE = 4


def _clean(value, limit: int = 80) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value or ""))[:limit]


def lookup_hash(sha256: str) -> dict:
    sha256 = str(sha256).strip().lower()
    if not _SHA256.match(sha256):
        return {"status": "error", "reason": "not a valid SHA-256 hash (64 hex characters)"}

    key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not key:
        return {"status": "unavailable", "reason": "VIRUSTOTAL_API_KEY is not set"}
    if looks_like_placeholder(key):
        return {
            "status": "unavailable",
            "reason": "VIRUSTOTAL_API_KEY still contains placeholder text; put the real key in .env",
        }

    found_key, missing_key = f"virustotal:{sha256}", f"virustotal:missing:{sha256}"
    hit = cache.get(found_key, TTL_SECONDS) or cache.get(missing_key, NOT_FOUND_TTL_SECONDS)
    if hit:
        return {**hit, "cached": True}

    cap = int(os.getenv("ENRICH_VIRUSTOTAL_DAILY_CAP", "450"))
    if cache.calls_today("virustotal") >= cap:
        return {
            "status": "rate_limited",
            "reason": f"daily cap of {cap} VirusTotal lookups reached",
        }
    if cache.calls_since("virustotal", 60) >= PER_MINUTE:
        return {
            "status": "rate_limited",
            "reason": "VirusTotal free tier allows 4 lookups per minute; try again shortly",
        }

    cache.record_call("virustotal")
    try:
        r = requests.get(URL.format(sha256), headers={"x-apikey": key}, timeout=15)
    except requests.RequestException as e:
        return {"status": "error", "reason": f"request failed ({type(e).__name__})"}

    if r.status_code == 404:
        result = {"status": "not_found", "source": "VirusTotal", "sha256": sha256}
        cache.put(missing_key, result)
        return {**result, "cached": False}
    if r.status_code == 429:
        return {"status": "rate_limited", "reason": "VirusTotal rate limit reached (HTTP 429)"}
    if r.status_code in (401, 403):
        return {
            "status": "error",
            "reason": f"VirusTotal rejected the API key (HTTP {r.status_code})",
        }
    if r.status_code != 200:
        return {"status": "error", "reason": f"VirusTotal returned HTTP {r.status_code}"}
    try:
        attrs = r.json()["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
        if malicious >= 5:
            verdict = "likely malicious"
        elif malicious >= 1 or suspicious >= 3:
            verdict = "suspicious (could be a false positive)"
        else:
            verdict = "no detections"
        result = {
            "status": "ok",
            "source": "VirusTotal",
            "sha256": sha256,
            "malicious": malicious,
            "suspicious": suspicious,
            "engines_total": total,
            "verdict": verdict,
            "name": _clean(attrs.get("meaningful_name")),
            "type": _clean(attrs.get("type_description")),
        }
    except (KeyError, ValueError, TypeError, AttributeError):
        return {"status": "error", "reason": "unexpected response from VirusTotal"}
    cache.put(found_key, result)
    return {**result, "cached": False}
