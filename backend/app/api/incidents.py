from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.database.database import get_db

from app.models.incident import Incident
from app.models.workflow import Workflow, Journal
from app.models.alert import Alert
from app.models.approval_decision import ApprovalDecision
from app.models.incident_action import IncidentAction
from app.models.playbook_execution import PlaybookExecution
from app.models.playbook_action import PlaybookAction
from app.models.threat_intelligence import ThreatIntelligence
from app.services.mitre_service import map_event_to_mitre


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"]
)


@router.get("/{incident_id}/report", response_class=PlainTextResponse)
def download_incident_report(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    alerts = db.query(Alert).filter(Alert.incident_id == incident_id).order_by(Alert.created_at.asc()).all()
    alert_ids = [alert.id for alert in alerts]
    intelligence = db.query(ThreatIntelligence).filter(ThreatIntelligence.alert_id.in_(alert_ids)).order_by(ThreatIntelligence.id.asc()).all() if alert_ids else []
    executions = db.query(PlaybookExecution).filter(PlaybookExecution.alert_id.in_(alert_ids)).order_by(PlaybookExecution.started_at.asc()).all() if alert_ids else []
    execution_ids = [execution.id for execution in executions]
    steps = db.query(PlaybookAction).filter(PlaybookAction.execution_id.in_(execution_ids)).order_by(PlaybookAction.execution_id, PlaybookAction.step_number).all() if execution_ids else []
    approvals = db.query(ApprovalDecision).filter(ApprovalDecision.alert_id.in_(alert_ids)).order_by(ApprovalDecision.decided_at.asc()).all() if alert_ids else []
    actions = db.query(IncidentAction).filter(IncidentAction.incident_id == incident_id).order_by(IncidentAction.created_at.asc()).all()

    lines = [
        f"# Incident Report: {incident.title}",
        "",
        f"- Incident ID: {incident.id}",
        f"- Status: {incident.status}",
        f"- Severity: {incident.severity}",
        f"- Priority: {incident.priority}",
        f"- Risk score: {incident.risk_score}/100",
        f"- Created: {incident.created_at.isoformat()} UTC",
        f"- Last updated: {incident.updated_at.isoformat()} UTC",
        f"- Summary: {incident.description or 'No description recorded.'}",
        "",
        "## Alerts",
    ]
    if not alerts:
        lines.append("No alerts are linked to this incident.")
    for alert in alerts:
        techniques = map_event_to_mitre(alert.event_type)
        technique_labels = ", ".join(
            f"{technique['id']} {technique['name']}" for technique in techniques
        ) or "Not mapped"
        lines.extend([
            f"### Alert #{alert.id}: {alert.event_type}",
            f"- Source: {alert.source}",
            f"- Severity / priority / risk: {alert.severity} / {alert.priority} / {alert.risk_score}",
            f"- Status: {alert.status}",
            f"- Observed: {alert.timestamp.isoformat()} UTC",
            f"- Source IP: {alert.source_ip or 'unknown'}; destination IP: {alert.destination_ip or 'unknown'}",
            f"- ATT&CK candidates: {technique_labels}",
            "",
        ])

    lines.extend(["## IOC intelligence", ""])
    if not intelligence:
        lines.append("No IOC enrichment records are available.")
    for item in intelligence:
        lines.append(f"- {item.ioc_type}: `{item.ioc_value}` - {item.reputation} ({item.confidence_score}% confidence) via {item.source}")

    lines.extend(["", "## Playbook execution", ""])
    if not executions:
        lines.append("No playbooks were selected for this incident's alerts.")
    for execution in executions:
        lines.append(f"### {execution.playbook_name} - {execution.execution_status}")
        for step in [action for action in steps if action.execution_id == execution.id]:
            lines.append(f"- Step {step.step_number}: {step.action} [{step.status}]")
        lines.append("")

    lines.extend(["## Analyst approvals", ""])
    lines.extend([f"- Alert #{item.alert_id}: {item.decision} by {item.analyst} at {item.decided_at.isoformat()} UTC. {item.comments or ''}" for item in approvals] or ["No approval decisions recorded."])
    lines.extend(["", "## Incident actions", ""])
    lines.extend([f"- {item.created_at.isoformat()} UTC: {item.action} by {item.analyst} ({item.previous_status or 'n/a'} -> {item.new_status}). {item.comments or ''}" for item in actions] or ["No incident actions recorded."])
    flow = db.get(Workflow, incident_id)
    if flow:
        lines.extend(["", "## Resolution", f"Owner {flow.owner}", f"Stage {flow.stage}", f"Classification {flow.classification or 'pending'}", f"Mode {flow.policy['mode']}", "", "## Workflow journal"])
        for entry in db.query(Journal).filter_by(case_id=incident_id).order_by(Journal.id):
            lines.append(f"- {entry.at.isoformat()} UTC {entry.actor} {entry.event} {entry.detail}")
    lines.extend(["", "---", "Generated by NexSentra. ATT&CK mappings are candidate classifications and should be validated by an analyst."])
    return PlainTextResponse("\n".join(lines), headers={"Content-Disposition": f'attachment; filename="incident-{incident_id}-report.md"'})


# ==================================================
# GET ALL INCIDENTS
# ==================================================

@router.get("/")
def get_incidents(
    db: Session = Depends(get_db)
):
    incidents = (
        db.query(Incident)
        .order_by(Incident.id.desc())
        .all()
    )

    return incidents


# ==================================================
# GET SINGLE INCIDENT
# ==================================================

@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return incident


# ==================================================
# GET ALERTS BELONGING TO INCIDENT
# ==================================================

@router.get("/{incident_id}/alerts")
def get_incident_alerts(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    alerts = (
        db.query(Alert)
        .filter(Alert.incident_id == incident_id)
        .order_by(Alert.id.desc())
        .all()
    )

    return {
        "incident_id": incident.id,
        "incident_title": incident.title,
        "alert_count": len(alerts),
        "alerts": alerts
    }


# ==================================================
# UPDATE INCIDENT STATUS
# ==================================================

@router.get("/{incident_id}/actions")
def get_incident_actions(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    actions = (
        db.query(IncidentAction)
        .filter(
            IncidentAction.incident_id == incident_id
        )
        .order_by(
            IncidentAction.created_at.desc()
        )
        .all()
    )

    return [
        {
            "id": action.id,
            "incident_id": action.incident_id,
            "action": action.action,
            "analyst": action.analyst,
            "comments": action.comments,
            "previous_status": action.previous_status,
            "new_status": action.new_status,
            "created_at": action.created_at
        }
        for action in actions
    ]


# ==================================================
# GET INCIDENT TIMELINE
# ==================================================

@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    timeline = []

    # --------------------------------------------------
    # INCIDENT CREATED
    # --------------------------------------------------

    timeline.append({
        "type": "incident",
        "event": "incident_created",
        "timestamp": incident.created_at,
        "description": (
            f"Incident created: {incident.title}"
        )
    })

    # --------------------------------------------------
    # GET INCIDENT ALERTS
    # --------------------------------------------------

    alerts = (
        db.query(Alert)
        .filter(
            Alert.incident_id == incident_id
        )
        .all()
    )

    alert_ids = [
        alert.id
        for alert in alerts
    ]

    # --------------------------------------------------
    # ALERT CREATED
    # --------------------------------------------------

    for alert in alerts:
        timeline.append({
            "type": "alert",
            "event": "alert_created",
            "timestamp": alert.created_at,
            "alert_id": alert.id,
            "severity": alert.severity,
            "priority": alert.priority,
            "risk_score": alert.risk_score,
            "status": alert.status,
            "description": (
                f"Alert #{alert.id} ingested from "
                f"{alert.source}"
            )
        })

    # --------------------------------------------------
    # PLAYBOOK EXECUTIONS
    # --------------------------------------------------

    if alert_ids:

        executions = (
            db.query(PlaybookExecution)
            .filter(
                PlaybookExecution.alert_id.in_(alert_ids)
            )
            .all()
        )

        for execution in executions:

            timeline.append({
                "type": "playbook",
                "event": "playbook_executed",
                "timestamp": (
                    execution.completed_at
                    or execution.started_at
                ),
                "execution_id": execution.id,
                "alert_id": execution.alert_id,
                "playbook_name": execution.playbook_name,
                "status": execution.execution_status,
                "description": (
                    f"Playbook '{execution.playbook_name}' "
                    f"executed for Alert #{execution.alert_id}"
                )
            })

    # --------------------------------------------------
    # APPROVAL DECISIONS
    # --------------------------------------------------

    if alert_ids:

        decisions = (
            db.query(ApprovalDecision)
            .filter(
                ApprovalDecision.alert_id.in_(alert_ids)
            )
            .all()
        )

        for decision in decisions:

            timeline.append({
                "type": "approval",
                "event": decision.decision,
                "timestamp": decision.decided_at,
                "alert_id": decision.alert_id,
                "analyst": decision.analyst,
                "comments": decision.comments,
                "description": (
                    f"Approval decision "
                    f"'{decision.decision}' "
                    f"for Alert #{decision.alert_id}"
                )
            })

    # --------------------------------------------------
    # INCIDENT ACTIONS
    # --------------------------------------------------

    actions = (
        db.query(IncidentAction)
        .filter(
            IncidentAction.incident_id == incident_id
        )
        .all()
    )

    for action in actions:

        timeline.append({
            "type": "incident_action",
            "event": action.action,
            "timestamp": action.created_at,
            "analyst": action.analyst,
            "comments": action.comments,
            "previous_status": action.previous_status,
            "new_status": action.new_status,
            "description": (
                f"Incident action: {action.action}"
            )
        })

    # --------------------------------------------------
    # SORT ALL EVENTS CHRONOLOGICALLY
    # --------------------------------------------------

    timeline.sort(
        key=lambda event: event["timestamp"]
    )

    # --------------------------------------------------
    # RETURN TIMELINE
    # --------------------------------------------------

    return {
        "incident_id": incident.id,
        "incident_title": incident.title,
        "status": incident.status,
        "severity": incident.severity,
        "priority": incident.priority,
        "risk_score": incident.risk_score,
        "timeline": timeline
    }


# ==================================================
# GET COMPLETE INCIDENT CASE
# ==================================================

@router.get("/{incident_id}/case")
def get_incident_case(
    incident_id: int,
    db: Session = Depends(get_db)
):
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    # ==================================================
    # ALERTS
    # ==================================================

    alerts = (
        db.query(Alert)
        .filter(
            Alert.incident_id == incident_id
        )
        .order_by(Alert.id.desc())
        .all()
    )

    alert_data = []

    for alert in alerts:

        alert_data.append({
            "id": alert.id,
            "source": alert.source,
            "event_type": alert.event_type,
            "severity": alert.severity,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "timestamp": alert.timestamp,
            "risk_score": alert.risk_score,
            "priority": alert.priority,
            "status": alert.status,
            "incident_id": alert.incident_id,
            "mitre_attack": map_event_to_mitre(alert.event_type),
        })

    # ==================================================
    # APPROVAL DECISIONS
    # ==================================================

    alert_ids = [
        alert.id
        for alert in alerts
    ]

    approval_data = []

    if alert_ids:

        decisions = (
            db.query(ApprovalDecision)
            .filter(
                ApprovalDecision.alert_id.in_(alert_ids)
            )
            .order_by(
                ApprovalDecision.decided_at.desc()
            )
            .all()
        )

        for decision in decisions:

            approval_data.append({
                "id": decision.id,
                "alert_id": decision.alert_id,
                "decision": decision.decision,
                "analyst": decision.analyst,
                "comments": decision.comments,
                "decided_at": decision.decided_at
            })

    # ==================================================
    # INCIDENT ACTIONS
    # ==================================================

    actions = (
        db.query(IncidentAction)
        .filter(
            IncidentAction.incident_id == incident_id
        )
        .order_by(
            IncidentAction.created_at.desc()
        )
        .all()
    )

    action_data = []

    for action in actions:

        action_data.append({
            "id": action.id,
            "action": action.action,
            "analyst": action.analyst,
            "comments": action.comments,
            "previous_status": action.previous_status,
            "new_status": action.new_status,
            "created_at": action.created_at
        })

    # ==================================================
    # PLAYBOOK EXECUTIONS
    # ==================================================

    playbook_data = []

    if alert_ids:

        executions = (
            db.query(PlaybookExecution)
            .filter(
                PlaybookExecution.alert_id.in_(alert_ids)
            )
            .order_by(
                PlaybookExecution.started_at.desc()
            )
            .all()
        )

        for execution in executions:

            playbook_data.append({
                "id": execution.id,
                "alert_id": execution.alert_id,
                "playbook_name": execution.playbook_name,

                # Frontend-compatible status
                "status": execution.execution_status,

                # Original model field
                "execution_status":
                    execution.execution_status,

                "started_at": execution.started_at,
                "completed_at": execution.completed_at
            })

    # ==================================================
    # RETURN COMPLETE SOC CASE
    # ==================================================

    return {
        "incident": {
            "id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "priority": incident.priority,
            "status": incident.status,
            "risk_score": incident.risk_score,
            "description": incident.description,
            "created_at": incident.created_at,
            "updated_at": incident.updated_at
        },

        "alerts": alert_data,

        "approval_decisions": approval_data,

        "incident_actions": action_data,

        "playbook_executions": playbook_data
    }
