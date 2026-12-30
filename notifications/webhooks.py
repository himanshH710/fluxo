"""Notification webhooks for Fluxo incidents.

Sends incident alerts to Telegram and Slack via incoming webhooks.
Configured via environment variables:

    TELEGRAM_BOT_TOKEN  - Telegram bot token
    TELEGRAM_CHAT_ID    - Telegram chat ID to send to
    SLACK_WEBHOOK_URL   - Slack incoming webhook URL

Usage:

    from notifications.webhooks import notify_incident
    notify_incident(incident_dict)
"""

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def _post(url: str, payload: dict, timeout: int = 10) -> tuple[bool, str]:
    """POST JSON to a webhook URL. Returns (ok, message)."""
    data = json.dumps(payload).encode("utf-8")
    req = Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return resp.status == 200, body[:200]
    except HTTPError as e:
        return False, f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:200]}"
    except URLError as e:
        return False, f"URL error: {e}"
    except Exception as e:  # noqa: BLE001
        return False, f"error: {e}"


def _telegram_url() -> str | None:
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    if token and chat_id:
        return f"https://api.telegram.org/bot{token}/sendMessage"
    return None


def _slack_url() -> str | None:
    return os.getenv("SLACK_WEBHOOK_URL", "").strip() or None


def _format_incident(inc: dict) -> str:
    lines = [
        f"*Fluxo Incident {inc['id']}*",
        f"*Title:* {inc['title']}",
        f"*Priority:* {inc['priority']} (score {inc['score']})",
        f"*Status:* {inc['status']}",
        f"*Hosts:* {', '.join(inc['hosts'])}",
        f"*Linked by:* {inc['linked_by']}",
        "",
        "*Alerts:*",
    ]
    for a in inc["alerts"][:10]:
        lines.append(f"  • [{a['severity'].upper()}] {a['rule']}: {a['summary'][:100]}")
    if len(inc["alerts"]) > 10:
        lines.append(f"  ... and {len(inc['alerts']) - 10} more")
    lines.append("")
    lines.append("_Score breakdown:_")
    for line in inc["score_breakdown"]:
        lines.append(f"  {line}")
    return "\n".join(lines)


def notify_incident(inc: dict) -> list[tuple[str, bool, str]]:
    """Send an incident notification to all configured webhooks.

    Returns a list of (service, ok, message) tuples.
    """
    results = []
    text = _format_incident(inc)

    tg_url = _telegram_url()
    if tg_url:
        ok, msg = _post(
            tg_url,
            {"chat_id": os.getenv("TELEGRAM_CHAT_ID", ""), "text": text, "parse_mode": "Markdown"},
        )
        results.append(("telegram", ok, msg))

    slack_url = _slack_url()
    if slack_url:
        ok, msg = _post(slack_url, {"text": text})
        results.append(("slack", ok, msg))

    return results


def notify_incidents(incs: list[dict]) -> list[tuple[str, bool, str]]:
    """Send notifications for multiple incidents. Returns combined results."""
    results = []
    for inc in incs:
        results.extend(notify_incident(inc))
    return results
