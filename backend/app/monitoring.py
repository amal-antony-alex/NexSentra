"""Low-cardinality operations metrics, independent of sensitive event contents."""
from datetime import datetime,timedelta,timezone
import json
import socket

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy import Column,DateTime,String,func,or_
from sqlalchemy.orm import Session

from app.database.database import Base,SessionLocal,get_db
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.workflow import Job,Workflow,Journal

router=APIRouter()


class Pulse(Base):
    __tablename__="worker_pulses"
    worker=Column(String(128),primary_key=True)
    seen=Column(DateTime,nullable=False)
    scan=Column(DateTime)


def heartbeat(scanned):
    at=datetime.now(timezone.utc).replace(tzinfo=None)
    name=socket.gethostname()[:128]
    with SessionLocal.begin() as db:
        pulse=db.get(Pulse,name)
        if not pulse:
            pulse=Pulse(worker=name)
            db.add(pulse)
        pulse.seen=at
        if scanned:
            pulse.scan=at


def approval_start():
    return func.coalesce(
        latest_pause(),Incident.created_at)


def latest_pause():
    from sqlalchemy import select
    return select(func.max(Journal.at)).where(Journal.case_id==Workflow.id,Journal.event.in_(
        ["pending","manual_request","authority_changed","contain.held"])).correlate(Workflow).scalar_subquery()


@router.get("/monitoring")
def monitoring(db:Session=Depends(get_db)):
    now=datetime.now(timezone.utc).replace(tzinfo=None)
    lines=[]
    def gauge(metric,help_text,values):
        name="nexsentra_"+metric
        lines.extend(["# HELP "+name+" "+help_text,"# TYPE "+name+" gauge"])
        for labels,value in values:
            suffix="{"+",".join(k+"="+json.dumps(v) for k,v in labels.items())+"}" if labels else ""
            lines.append(f"{name}{suffix} {value}")
    def scalar(metric,help_text,value):
        gauge(metric,help_text,[({},value)])
    scalar("workers_ready","Workers seen in the last 90 seconds.",
        db.query(Pulse).filter(Pulse.seen>=now-timedelta(seconds=90)).count())
    from app.analytics import Schedule
    due=db.query(func.min(Schedule.due)).scalar()
    scalar("analytics_delay_seconds","Seconds past the oldest aggregate window end, including the settling delay.",
           max(0,int((now-due).total_seconds())) if due else 0)
    scan=db.query(func.max(Pulse.scan)).scalar()
    scalar("scan_age_seconds","Seconds since the latest successful scheduled scan, or -1 before the first.",
           int(max(0,(now-scan).total_seconds())) if scan else -1)
    oldest=db.query(func.min(Job.due)).filter(Job.state=="queued",Job.due<=now).scalar()
    scalar("queue_delay_seconds","Age of the oldest overdue queued job.",int((now-oldest).total_seconds()) if oldest else 0)
    counts=dict(db.query(Job.state,func.count()).group_by(Job.state).all())
    gauge("jobs","Current job totals by state.",[({"state":k},counts.get(k,0))
        for k in ("queued","held","failed","disabled","accepted","delivered","completed","simulated")])
    cases=db.query(Incident.priority,func.count()).join(Workflow,Incident.id==Workflow.id).filter(
          Workflow.closed.is_(None)).group_by(Incident.priority)
    criticality=dict(cases.all())
    gauge("open_cases","Open managed cases by priority.",[({"priority":p},criticality.get(p,0)) for p in ("P1","P2","P3","P4")])
    active=db.query(Workflow).join(Incident,Incident.id==Workflow.id).filter(Workflow.closed.is_(None))
    scalar("overdue_approvals","Pending P1 approvals beyond five minutes.",active.filter(
        Incident.priority=="P1",Workflow.stage=="pending",approval_start()<=now-timedelta(minutes=5)).count())
    scalar("overdue_cases","P1 or P2 cases exceeding their response target.",active.filter(or_(
        (Incident.priority=="P1") & (Incident.created_at<=now-timedelta(hours=2)),
        (Incident.priority=="P2") & (Incident.created_at<=now-timedelta(hours=8)))).count())
    scalar("alerts_last_hour","Alerts ingested in the trailing hour.",
           db.query(Alert).filter(Alert.created_at>=now-timedelta(hours=1)).count())
    return Response(content="\n".join(lines)+"\n",media_type="text/plain; version=0.0.4; charset=utf-8")
