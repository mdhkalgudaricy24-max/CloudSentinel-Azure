
"""
Geolocated Telegram alerts - Azure port of the original Lambda's alert section.

AWS original: ip-api.com lookup + two message templates + sns.publish().
Azure: same lookup and templates, sent through Telegram Bot API.
"""

import json
import logging
import os
import urllib.request

from detector import EVENT_SAS_CREDENTIAL, StorageEvent


def geolocate(ip: str) -> str:
    """Best-effort IP geolocation. Never raises."""
    try:
        with urllib.request.urlopen(
            f"http://ip-api.com/json/{ip}", timeout=3
        ) as resp:
            geo = json.loads(resp.read())

        if geo.get("status") == "fail":
            return "Unknown"

        return f"{geo.get('city', 'Unknown')}, {geo.get('country', 'Unknown')}"

    except Exception:
        return "Unknown"


def build_message(
    event: StorageEvent,
    event_type: str,
    location: str,
    response: str
):
    """Build the appropriate honeytoken alert message."""

    if event_type == EVENT_SAS_CREDENTIAL:
        subject = "🚨 SAS HONEYTOKEN TRIGGERED - credential access detected"

        body = f"""
🚨 SAS HONEYTOKEN TRIGGERED 🚨

Fake Azure Storage SAS credentials were used.
An attacker may have found exposed Azure keys.

Event: {event.operation}
Container: {event.container}
Blob: {event.blob or '-'}
Auth: {event.auth_type}
Time: {event.event_time}
Source IP: {event.caller_ip}
Location: {location}
User Agent: {event.user_agent}

Automated response: {response}

Investigate immediately and confirm the credential is revoked.
"""

    else:
        subject = (
            "🚨 BLOB HONEYTOKEN TRIGGERED - "
            "Unauthorized Container Access Detected"
        )

        body = f"""
🚨 BLOB HONEYTOKEN TRIGGERED 🚨

Honey container was accessed.
An attacker may be performing reconnaissance inside your Azure subscription.

Event: {event.operation}
Container: {event.container}
Blob: {event.blob or '-'}
Auth: {event.auth_type}
Time: {event.event_time}
Source IP: {event.caller_ip}
Location: {location}
User Agent: {event.user_agent}

Automated response: {response}

Investigate immediately.
"""

    return subject, body


def send_telegram(subject: str, body: str) -> bool:
    """Send notification through Telegram Bot API."""

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")

    if not token or not chat_id:
        logging.warning(
            "TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID not configured"
        )
        return False

    payload = {
        "chat_id": chat_id,
        "text": f"{subject}\n\n{body}",
        "disable_web_page_preview": True
    }

    url = f"https://api.telegram.org/bot{token}/sendMessage"

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))

        if not result.get("ok"):
            logging.error("Telegram API rejected the notification")
            return False

        logging.info("Telegram alert delivered successfully")
        return True

    except Exception as exc:
        logging.error(
            "Telegram notification failed: %s",
            type(exc).__name__
        )
        return False


def send_alert(
    event: StorageEvent,
    event_type: str,
    response: str
) -> bool:
    """Geolocate the source and send the alert through Telegram."""

    location = geolocate(event.caller_ip)
    subject, body = build_message(
        event,
        event_type,
        location,
        response
    )

    return send_telegram(subject, body)
