"""P1 Microsoft Teams Workflows notifications. Webhook secrets stay with the worker."""
import os
from urllib.parse import urlsplit

import requests

from app.models.workflow import Job

AUDIENCES = {"teams_ciso": "CISO", "teams_it": "IT director", "teams_legal": "Legal"}


def route(db, flow, incident, breach=False):
    from app.operations import audit, enqueue

    if incident.priority != "P1":
        return
    # Caller holds the case lock or is creating the case in this transaction.
    existing = {kind for kind, in db.query(Job.kind).filter(
        Job.case_id == flow.id, Job.kind.in_(AUDIENCES))}
    for kind, audience in AUDIENCES.items():
        if kind in existing or (kind == "teams_legal" and not breach):
            continue
        enqueue(db, flow, kind, priority="P1", notification_mode=flow.policy["mode"])
        audit(db, flow, "automation", kind + ".queued", audience)


def send(job, flow):
    url = os.getenv(job.kind.upper() + "_WEBHOOK", "")
    if not url:
        return "disabled", "Teams workflow unconfigured"
    if job.body.get("notification_mode") != "live" or flow.policy["mode"] != "live":
        return "simulated", "Simulation suppressed Teams notification"
    target = urlsplit(url)
    if (target.scheme != "https" or target.username is not None or target.fragment
            or target.port not in (None, 443) or not (target.hostname or "").endswith(
                (".api.powerplatform.com", ".logic.azure.com"))):
        raise ValueError("Expected Microsoft workflow HTTPS endpoint")
    base = os.getenv("CONSOLE_URL", "").rstrip("/")
    console = urlsplit(base)
    if (console.scheme != "https" or not console.hostname or console.username is not None
            or console.query or console.fragment):
        raise ValueError("Set the protected HTTPS console address")
    mode = "LIVE" if flow.policy["mode"] == "live" else "SIMULATION"
    title = f"{mode} · P1 incident #{flow.id} · {AUDIENCES[job.kind]}"
    reason = ("Suspected data breach. Review with incident command."
              if job.kind == "teams_legal" else "Coordinate with the on-call incident lead.")
    card = {"type": "AdaptiveCard", "version": "1.2", "body": [
        {"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": True},
        {"type": "TextBlock", "text": reason, "wrap": True},
        {"type": "TextBlock", "text": "Current stage · " + flow.stage, "wrap": True}],
        "actions": [{"type": "Action.OpenUrl", "title": "Review case",
                     "url": f"{base}/#case-{flow.id}"}]}
    body = {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
    response = requests.post(url, json=body, headers={"Idempotency-Key": job.token},
                             allow_redirects=False, timeout=(3, 10))
    if response.status_code not in (200, 201, 202, 204):
        raise ValueError("Workflow request rejected")
    return "accepted", f"Teams workflow HTTP {response.status_code}, channel delivery unconfirmed"
