from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.database.database import get_db

from app.models.alert import Alert

from app.models.threat_intelligence import (
    ThreatIntelligence
)

from app.models.playbook_execution import (
    PlaybookExecution
)

from app.models.approval_decision import (
    ApprovalDecision
)

router = APIRouter(
    prefix="/alerts",
    tags=["Alerts"]
)


# ==================================================
# CREATE AND PROCESS ALERT
# ==================================================

@router.get("/")
def get_alerts(
    db: Session = Depends(get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    status: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    incident_id: int | None = Query(None, ge=1),
):
    query = db.query(Alert)
    if status:
        query = query.filter(Alert.status == status.strip().lower())
    if severity:
        query = query.filter(Alert.severity == severity.strip().lower())
    if source:
        query = query.filter(Alert.source == source.strip().lower())
    if incident_id:
        query = query.filter(Alert.incident_id == incident_id)
    return query.order_by(Alert.id.desc()).offset(skip).limit(limit).all()


# ==================================================
# GET SINGLE ALERT
# ==================================================

@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return alert


# ==================================================
# UPDATE ALERT STATUS
# ==================================================

@router.get("/{alert_id}/intelligence")
def get_alert_intelligence(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    intelligence_records = (
        db.query(ThreatIntelligence)
        .filter(
            ThreatIntelligence.alert_id
            == alert_id
        )
        .all()
    )

    return {
        "alert_id": alert_id,
        "threat_intelligence": (
            intelligence_records
        )
    }


# ==================================================
# GET ALERT PLAYBOOK EXECUTIONS
# ==================================================

@router.get("/{alert_id}/executions")
def get_alert_executions(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    executions = (
        db.query(PlaybookExecution)
        .filter(
            PlaybookExecution.alert_id
            == alert_id
        )
        .order_by(
            PlaybookExecution.id.desc()
        )
        .all()
    )

    return {
        "alert_id": alert_id,
        "playbook_executions": executions
    }


# ==================================================
# HUMAN APPROVAL WORKFLOW
# ==================================================

@router.get("/{alert_id}/approval-decisions")
def get_approval_decisions(
    alert_id: int,
    db: Session = Depends(get_db)
):

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    decisions = (
        db.query(ApprovalDecision)
        .filter(
            ApprovalDecision.alert_id
            == alert_id
        )
        .order_by(
            ApprovalDecision.id.desc()
        )
        .all()
    )

    return {
        "alert_id": alert_id,
        "approval_decisions": decisions
    }
