"""Optional outbound SOC notifications (Slack-compatible webhook format)."""

import logging

import requests

from app.settings import settings

logger = logging.getLogger("nexsentra.notifications")


def notify_high_priority_alert(alert: dict, incident_id: int | None) -> dict:
    if alert.get("priority") not in {"P1", "P2"}:
        return {"status": "not_required"}
    if not settings.notification_webhook_url:
        return {"status": "not_configured"}

    message = (
        f"NexSentra {alert.get('priority')} alert: {alert.get('event_type')} "
        f"from {alert.get('source')} (risk {alert.get('risk_score')}/100). "
        f"Incident #{incident_id if incident_id is not None else 'unassigned'} requires analyst review."
    )
    try:
        response = requests.post(settings.notification_webhook_url, json={"text": message}, timeout=5, allow_redirects=False)
        if not 200 <= response.status_code < 300:
            raise requests.HTTPError(f"Unexpected notification status: {response.status_code}")
        return {"status": "delivered", "http_status": response.status_code}
    except requests.RequestException as error:
        logger.warning("High-priority alert notification failed: %s", error.__class__.__name__)
        return {"status": "failed", "error": "Notification provider request failed"}
