"""Inbound webhook adapters for external security products."""

from datetime import datetime, timezone
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.operations import ingest
from fastapi import Request
from pydantic import ValidationError
from app.database.database import get_db
from app.schemas.alert import AlertCreate

router = APIRouter(prefix="/integrations", tags=["Integrations"])


class WazuhWebhookPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str = Field(min_length=1, max_length=160)
    timestamp: datetime | None = None
    rule: dict[str, Any] = Field(default_factory=dict)
    agent: dict[str, Any] = Field(default_factory=dict)
    data: dict[str, Any] = Field(default_factory=dict)
    location: str | None = None
    full_log: str | None = None


def _event_type(rule: dict[str, Any], data: dict[str, Any]) -> str:
    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        raise HTTPException(422,"Invalid groups")
    normalized_groups = {re.sub(r"[^a-z0-9_]+", "_", str(group).lower()).strip("_") for group in groups}
    known = {"brute_force", "malware_detected", "ransomware_detected", "suspicious_login", "phishing_detected", "malicious_ip", "port_scan", "data_exfiltration", "privilege_escalation"}
    matched = sorted(normalized_groups & known)
    if matched:
        return matched[0]
    if any("authentication_failed" in group or "brute_force" in group for group in normalized_groups):
        return "brute_force"

    text = " ".join(str(value) for value in (rule.get("description", ""), *groups)).lower()
    if "ransom" in text:
        return "ransomware_detected"
    if "phish" in text:
        return "phishing_detected"
    if "malware" in text or "virus" in text:
        return "malware_detected"
    if "brute force" in text or "multiple failed" in text or "authentication failed" in text:
        return "brute_force"
    if "privilege escalation" in text:
        return "privilege_escalation"
    if "exfiltration" in text:
        return "data_exfiltration"
    if "port scan" in text or "network service scan" in text:
        return "port_scan"

    return "wazuh_alert"


@router.post("/wazuh/webhook")
def receive_wazuh_alert(payload: WazuhWebhookPayload, request: Request, db: Session = Depends(get_db)):
    """Normalize a Wazuh JSON alert and send it through standard SOAR triage."""
    rule = payload.rule or {}
    if "level" not in rule:
        raise HTTPException(422,"Missing rule level")
    data = payload.data or {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="Wazuh rule.level must be an integer")
    severity = "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 4 else "low"
    timestamp = payload.timestamp or datetime.now(timezone.utc)
    raw_log = payload.full_log or json.dumps(payload.model_dump(mode="json", exclude_none=True), ensure_ascii=False)
    try:
        alert = AlertCreate(
        source="wazuh",
        event_type=_event_type(rule, data),
        severity=severity,
        source_ip=data.get("srcip") or data.get("src_ip"),
        destination_ip=data.get("dstip") or data.get("dst_ip"),
        raw_log=raw_log[:250_000],
        timestamp=timestamp,
    )
    except ValidationError as exc:
        raise HTTPException(422,"Invalid Wazuh alert") from exc
    return ingest(alert, request, db, payload.model_dump(mode="json"))


@router.get("/wazuh/health")
def wazuh_integration_health():
    return {"integration": "wazuh", "status": "ready", "ingest_path": "/integrations/wazuh/webhook"}
