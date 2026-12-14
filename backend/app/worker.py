"""PostgreSQL outbox. The receiver must deduplicate by Idempotency-Key."""
import logging
import os
import time
from datetime import timedelta
from pathlib import Path

import requests
from sqlalchemy import or_, and_
from app.database.database import SessionLocal
from app.operations import (Job, Workflow, Incident, Alert, Journal, PlaybookExecution,
    PlaybookAction, audit, enqueue, now, refresh_authority)
from app.settings import settings
from app.channels import jira, slack_card
from app import defender, entra, stakeholders
from app.monitoring import approval_start,heartbeat


def deliver(job, flow, incident, db):
    body=dict(case_id=flow.id, owner=flow.owner, stage=flow.stage, **job.body)
    headers={"Idempotency-Key":job.token}
    if job.kind in stakeholders.AUDIENCES:
        return stakeholders.send(job, flow)
    if job.kind=="notify":
        url=settings.notification_webhook_url
        if not url:
            return "disabled","Webhook unconfigured"
        link=os.getenv("CONSOLE_URL","").rstrip("/")
        reason=job.body.get("reason","case update")
        body=slack_card(flow,f"NexSentra {reason} | {incident.priority} • Case #{flow.id} • {flow.stage} • {link}/#case-{flow.id}")
    else:
        prefix="TICKET" if job.kind=="ticket" else "RESPONSE"
        if prefix=="RESPONSE":
            if flow.stage!=("responding" if job.kind=="contain" else "recovering"):
                raise ValueError("Unexpected case state")
            if flow.policy["mode"]=="simulation":
                return "simulated","No external changes"
            if flow.policy.get("provider")=="defender":
                prior=None
                if job.kind=="recover":
                    prior=db.query(Job).filter_by(case_id=flow.id,kind="contain",state="completed").first()
                return defender.perform(job,flow,prior)
            if flow.policy.get("provider")=="entra":
                prior=None
                if job.kind=="recover":
                    prior=db.query(Job).filter_by(case_id=flow.id,kind="contain",state="completed").first()
                return entra.perform(job,flow,prior)
            body.update(operation=job.kind,request_id=job.token)
            if job.kind=="recover":
                original=db.query(Job).filter_by(case_id=flow.id,kind="contain",state="completed").first()
                if not original:
                    raise ValueError("No confirmed containment")
                body.update(containment_receipt=original.receipt)
        else:
            body.update(policy=flow.policy,classification=flow.classification,
                        timeline=[{"at":e.at.isoformat(),"actor":e.actor,"event":e.event,"detail":e.detail}
                                  for e in db.query(Journal).filter_by(case_id=flow.id).order_by(Journal.id)])
            if os.getenv("JIRA_SITE"):
                return jira(body,incident,db)
        url=os.getenv(prefix+"_URL","")
        if not url and prefix=="TICKET":
            return "disabled","Ticket connector unconfigured"
        token=os.environ[prefix+"_TOKEN"]
        if not token:
            raise ValueError("Missing token")
        headers["Authorization"]="Bearer "+token
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    res=requests.post(url,json=body,headers=headers,allow_redirects=False,timeout=(3,10))
    if res.status_code not in (200,201,204):
        raise ValueError("Unexpected provider response")
    if job.kind in ("contain","recover"):
        result=res.json()
        if result.get("request_id")!=job.token or result.get("status")!="completed" or not result.get("receipt"):
            raise ValueError("Missing confirmation")
        return "completed",str(result["receipt"])[:200]
    return "delivered",str(res.status_code)


def deadlines():
    current=now()
    with SessionLocal.begin() as db:
        # Distinct events allow one approval reminder and one resolution reminder.
        for alert, predicate in (
            ("approval_overdue",and_(Workflow.stage=="pending",Incident.priority=="P1",
                approval_start()<=current-timedelta(minutes=5))),
            ("resolution_overdue",or_(and_(Incident.priority=="P1",Incident.created_at<=current-timedelta(hours=2)),
                and_(Incident.priority=="P2",Incident.created_at<=current-timedelta(hours=8))))):
            sent=db.query(Journal.id).filter(Journal.case_id==Workflow.id,Journal.event==alert).exists()
            rows=db.query(Workflow).join(Incident,Workflow.id==Incident.id).filter(
                predicate,Workflow.closed.is_(None),~sent).order_by(Workflow.id).with_for_update(
                    of=Workflow,skip_locked=True).limit(50).all()
            for flow in rows:
                audit(db,flow,"scheduler",alert,"Response deadline elapsed")
                enqueue(db,flow,"notify",reason=alert)


def tick():
    with SessionLocal.begin() as db:
        job=db.query(Job).filter(Job.state=="queued",Job.due<=now()).order_by(Job.id).with_for_update(skip_locked=True).first()
        if not job:
            return False
        flow=db.query(Workflow).filter_by(id=job.case_id).with_for_update().one()
        incident=db.get(Incident,flow.id)
        if job.kind in ("contain","recover") and refresh_authority(
                db,flow,incident,automatic=job.body.get("approved_by")=="automation"):
            job.state,job.receipt="held","Review required before dispatch"
            flow.stage="pending" if job.kind=="contain" else "remediation"
            if flow.stage=="pending":
                for record in db.query(Alert).filter_by(incident_id=flow.id):
                    record.status="awaiting_approval"
            audit(db,flow,"worker",job.kind+".held",job.receipt)
            return True
        job.attempts+=1
        try:
            job.state,job.receipt=deliver(job,flow,incident,db)
        except (requests.RequestException,KeyError,ValueError,AttributeError,TypeError,IndexError) as exc:
            job.receipt=type(exc).__name__
            job.state="failed" if job.attempts>=4 else "queued"
            job.due=now()+timedelta(seconds=5**min(job.attempts,4))
        audit(db,flow,"worker",job.kind+"."+job.state,job.receipt)
        if job.kind in ("contain","recover") and job.state!="queued":
            if job.state=="failed":
                flow.stage="failed"
                enqueue(db,flow,"notify",priority=incident.priority)
            elif job.kind=="contain":
                flow.stage="isolated"
                incident.status="contained"
            else:
                flow.stage="recovery_review"
                incident.status="resolved"
            incident.updated_at=now()
            for run in db.query(PlaybookExecution).join(Alert,Alert.id==PlaybookExecution.alert_id).filter(Alert.incident_id==flow.id):
                run.execution_status,run.completed_at=job.state,now()
                db.add(PlaybookAction(execution_id=run.id,step_number=5+job.id,action=job.kind,status=job.state,details=job.receipt))
            enqueue(db,flow,"ticket",event=job.kind)
        return True


if __name__=="__main__":
    from app.signins import scheduled
    from app.analytics import evaluate
    analytics_due=0
    next_scan=0
    while True:
        check=time.monotonic() >= next_scan
        scanned=False
        if check:
            next_scan=time.monotonic()+10
            try:
                deadlines()
                scheduled()
                scanned=True
            except Exception:
                logging.exception("Scheduled detection failed")
        processed=False
        if time.monotonic() >= analytics_due:
            try:
                processed=evaluate()
                analytics_due=time.monotonic()+(0 if processed else 3)
            except Exception:
                logging.exception("Aggregate detection failed")
                analytics_due=time.monotonic()+10
        try:
            if not tick() and not processed:
                time.sleep(1)
            if check:
                heartbeat(scanned)
            Path("/tmp/heartbeat").touch()
        except Exception:
            logging.exception("Outbox transaction failed")
            time.sleep(5)
