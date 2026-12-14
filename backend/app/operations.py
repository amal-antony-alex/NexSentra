"""One transaction per intake or analyst decision."""
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field, ConfigDict
from sqlalchemy import func, text
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from app.database.database import get_db
from app.models.workflow import Workflow, Journal, Job, Evidence
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.incident_action import IncidentAction
from app.models.approval_decision import ApprovalDecision
from app.models.playbook_execution import PlaybookExecution
from app.models.playbook_action import PlaybookAction
from app.models.threat_intelligence import ThreatIntelligence
from app.schemas.alert import AlertCreate
from app.services.normalization_service import normalize_alert
from app.services.triage_service import perform_initial_triage
from app.services.threat_intelligence_tracking_service import save_threat_intelligence
from app.services.mitre_service import map_event_to_mitre
from app.enrichment import enrich
from app.investigation import snapshot
from app.reference import lookup
from app.feedback import quarterly
from app import defender, entra, stakeholders
from app.settings import settings

router = APIRouter()
from app.governance import catalog, match, template
def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def audit(db, case, actor, event, detail=""):
    db.add(Journal(case_id=case.id, actor=actor, event=event, detail=detail))


def enqueue(db, case, kind, **body):
    db.add(Job(case_id=case.id, kind=kind, token=uuid.uuid4().hex, body=body))


def commit(db):
    try:
        db.commit()
    except StaleDataError:
        db.rollback()
        raise HTTPException(409, "Case changed. Refresh and review the evidence.")


class Telemetry(AlertCreate):
    entity: str | None = Field(None, min_length=1, max_length=200)
    event_id: str | None = Field(None, max_length=200)
    attributes: dict = Field(default_factory=dict)


@router.post("/alerts/")
@router.post("/telemetry")
def receive(alert: Telemetry, request: Request, db: Session = Depends(get_db)):
    return ingest(alert, request, db, alert.model_dump(mode="json", exclude_none=True))


def ingest(alert, request, db, payload, *, scheduled_detection=False):
    event = normalize_alert(alert)
    if event["source"] == "analytics" and not scheduled_detection:
        raise HTTPException(422, "Reserved scheduler source")
    if not all(event[k] and "\x00" not in event[k] for k in ("source","event_type","raw_log")):
        raise HTTPException(422, "Missing or invalid source, type or log")
    if len(json.dumps(payload)) > 500000 or "\\u0000" in json.dumps(payload):
        raise HTTPException(422, "Invalid telemetry payload")
    actor = request.state.actor
    entity = (getattr(alert,"entity",None) or event["destination_ip"] or event["source_ip"] or
              str((payload.get("agent") or {}).get("id") or uuid.uuid4())).strip().lower()
    if not entity or len(entity)>200:
        raise HTTPException(422, "Invalid entity")
    key = request.headers.get("Idempotency-Key") or getattr(alert,"event_id",None) or payload.get("id")
    fingerprint = digest([actor, event["source"], key or payload])
    attack = map_event_to_mitre(event["event_type"])
    tactic = attack[0]["tactic"] if attack else event["event_type"]
    native=None
    if getattr(request.state,"role",None)=="automation":
        native=defender.select(actor,event["source"],event["event_type"],entity,getattr(alert,"attributes",{}))
        if not native:
            native=entra.select(actor,event["source"],event["event_type"],getattr(alert,"attributes",{}))
    correlation = digest([entity,native["provider"],native["tenant"]]) if native else digest([entity,tactic])
    if db.bind.dialect.name == "postgresql":
        for value in sorted([fingerprint, correlation]):
            db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k":int(value[:15],16)})
    duplicate = db.query(Evidence).filter_by(fingerprint=fingerprint).first()
    if duplicate:
        if duplicate.digest != digest(payload):
            raise HTTPException(409,"Event ID already used with different evidence")
        prior = db.get(Alert,duplicate.id)
        return {"duplicate":True,"alert_id":prior.id,"incident":{"incident_id":prior.incident_id},"status":prior.status}
    context, intelligence = enrich(db, entity, event, payload)
    context["attack"]=attack
    event_type = event["event_type"]
    rule = match(db,event["source"],event_type)
    risk = perform_initial_triage(event, intelligence)
    elevated = context.get("criticality") == "production"
    executive = context["production_admin"]
    if executive or context["malicious"] or context["breach_suspected"]:
        event["severity"]="critical"
        risk=perform_initial_triage(event,intelligence)
    elif context["feed_hits"] and risk["priority"] not in ("P1","P2"):
        event["severity"]="high"
        risk=perform_initial_triage(event,intelligence)
    elif elevated:
        event["severity"]={"low":"medium","medium":"high","high":"critical","critical":"critical"}[event["severity"]]
        risk = perform_initial_triage(event, intelligence)
    actions = list(rule["actions"]) if rule else []
    if "block_source" in actions and not event["source_ip"]:
        actions.remove("block_source")
    if "block_c2" in actions and not context.get("c2"):
        actions.remove("block_c2")
    if "quarantine_messages" in actions and context.get("clicked") and context.get("compromised"):
        actions.append("isolate_endpoint")
    context["prediction"]="true_positive" if context["malicious"] else ("benign_positive" if context["trusted_verdict"]=="benign" else None)
    policy = dict(version=catalog["version"], name=rule["name"] if rule else "Manual investigation",
                  hours=rule["hours"] if rule else 24, actions=actions, entity=entity,
                  approval="ciso" if executive else "analyst", tags=[risk["priority"], tactic],
                  mode="live" if os.getenv("RESPONSE_URL") else "simulation")
    if native:
        policy.update(native)
        policy["tags"].append("CISO review")
    context["predicted_by"]=policy["name"]
    policy["breach_suspected"]=context["breach_suspected"]
    policy["production"]=elevated
    policy["admin"]=context.get("privilege")=="admin"
    if rule and rule.get("proposal_id"):
        policy["proposal_id"]=rule["proposal_id"]
    if context["feed_hits"]:
        policy["tags"].append("indicator match")
    policy["targets"]=[{"entity":entity,"source_ip":event["source_ip"],"c2":context.get("c2"),
                        "sender":context.get("sender"),"message_ids":context.get("message_ids",[])}]
    flow = db.query(Workflow).filter_by(correlation=correlation).with_for_update().first()
    if flow and flow.stage not in ("pending","investigating","escalated"):
        flow.correlation = None
        audit(db,flow,"automation","recurrence","New evidence requires a separate review")
        flow.stage="escalated" if flow.stage=="recovery_review" else flow.stage
        db.flush()
        flow=None
    fresh = flow is None
    if fresh:
        incident = Incident(title=event_type.replace("_"," ").title()+" incident",description=f"Affected entity {entity}",
                            priority=risk["priority"], risk_score=risk["risk_score"],severity=event["severity"],status="investigating")
        db.add(incident)
        db.flush()
        team = rule["team"] if rule else "Tier 1"
        flow = Workflow(id=incident.id,correlation=correlation,stage="investigating",policy=policy,
                        owner=("Tier 2 / " if risk["priority"] in ("P1","P2") else "")+team)
        db.add(flow)
        db.flush()
        audit(db,flow,actor,"created",entity)
    else:
        incident = db.get(Incident,flow.id)
        for flag in ("production","admin","breach_suspected"):
            policy[flag]=policy[flag] or flow.policy.get(flag,False)
        if flow.policy.get("operator"):
            policy["operator"]=flow.policy["operator"]
        if flow.policy["approval"]=="ciso" or (policy["production"] and policy["admin"]):
            policy["approval"]="ciso"
        policy["actions"]=sorted(set(flow.policy["actions"]+actions))
        policy["targets"]=flow.policy.get("targets",[])+policy["targets"]
        policy["hours"]=max(flow.policy["hours"],policy["hours"])
        flow.policy=policy
        flow.revision+=1
        if risk["risk_score"]>incident.risk_score:
            incident.risk_score,incident.priority,incident.severity=risk["risk_score"],risk["priority"],event["severity"]
            flow.owner="Tier 2"
    flow.stage="pending" if policy["actions"] else "investigating"
    incident.updated_at=now()
    record=Alert(**event,incident_id=incident.id,priority=risk["priority"],risk_score=risk["risk_score"],
                 status="awaiting_approval" if flow.stage=="pending" else "investigating")
    db.add(record)
    db.flush()
    if flow.stage=="pending" and not native and len(policy["targets"])==1 and not elevated and not executive and not context["breach_suspected"] and not context["limited"]:
        auto_mail = (event_type in ("phishing","phishing_detected") and context["trusted_verdict"]=="malicious"
                     and isinstance(context.get("affected_users"),list) and len(set(map(str,context["affected_users"])))>1
                     and context.get("clicked") is False and context.get("message_ids") and context.get("sender"))
        auto_identity = (event_type in ("impossible_travel","token_theft") and context["trusted_verdict"]=="malicious"
                         and context.get("geo_anomaly") is True and context.get("mfa") is False)
        if os.getenv("ALLOW_AUTOMATIC_RESPONSE")=="true" and ((auto_mail and actions==["quarantine_messages","block_sender"]) or (auto_identity and set(actions)<=set(["revoke_sessions","require_password_reset","require_mfa_registration","block_source"]))) and context.get("automation_authorized") is True and context.get("privilege")=="standard" and context.get("criticality")=="low":
            flow.stage="responding"
            record.status="investigating"
            enqueue(db,flow,"contain",policy=policy,approved_by="automation")
            audit(db,flow,"automation","auto_containment",policy["name"])
    if (fresh and flow.stage=="investigating" and risk["priority"]=="P4"
            and not elevated and context.get("privilege")=="standard"
            and context.get("criticality")=="low" and not context["breach_suspected"] and context["benign_confirmed"]
            and not context["limited"] and not context["malicious"]
            and not any(x.get("reputation")=="suspicious" for group in intelligence.values() for x in group)
            and {"actor":actor,"source":event["source"],"event_type":event_type,"entity":entity}
            in catalog.get("benign",[])):
        flow.stage,flow.closed,flow.classification,flow.correlation="closed",now(),"benign_positive",None
        incident.status=record.status="closed"
        audit(db,flow,"automation","suppressed","Reviewed exception and trusted benign verdict")
    context["investigation"] = jsonable_encoder(snapshot(
        db, entity, event["timestamp"], now(), flow.id, policy["mode"], list(context["prevalence_30d"])))
    db.add(Evidence(id=record.id,entity=entity,payload=payload,context=context,fingerprint=fingerprint,digest=digest(payload)))
    for group in intelligence.values():
        for item in group:
            save_threat_intelligence(db,record.id,item)
    run=PlaybookExecution(alert_id=record.id,playbook_name=policy["name"],execution_status=flow.stage,completed_at=flow.closed)
    db.add(run)
    db.flush()
    for i,(step,detail) in enumerate([("validated",event["source"]),("enriched",json.dumps(context)),
            ("classified",incident.priority),("routed",flow.owner),(flow.stage,json.dumps(policy))],1):
        db.add(PlaybookAction(execution_id=run.id,step_number=i,action=step,status="completed" if i<5 else flow.stage,details=detail))
        audit(db,flow,"automation",step,f"Alert {record.id} - {detail}")
    stakeholders.route(db,flow,incident,context["breach_suspected"])
    enqueue(db,flow,"ticket",alert=record.id)
    if incident.priority in ("P1","P2") or flow.stage=="pending":
        enqueue(db,flow,"notify",priority=incident.priority)
    result={"alert_id":record.id,"incident":{"incident_id":flow.id,"status":incident.status},
            "triage":risk,"playbook":policy,"playbook_execution_id":run.id,"status":record.status,
            "mitre_attack":attack,"multi_ioc_enrichment":intelligence,"context":context}
    if not scheduled_detection:
        commit(db)
    return result

def refresh_authority(db,flow,incident,automatic=False):
    """Preserve the strongest authority requirement seen across a case."""
    assets,_=lookup(db,flow.policy.get("entity",""),{})
    elevated=flow.policy.get("production") or any(a["criticality"]=="production" for a in assets)
    admin=flow.policy.get("admin") or any(a["privilege"]=="admin" for a in assets)
    upgrade=elevated and admin and flow.policy["approval"]!="ciso"
    revoke_auto=automatic and (os.getenv("ALLOW_AUTOMATIC_RESPONSE")!="true" or
        any(a["criticality"]!="low" or a["privilege"]!="standard" for a in assets))
    if not upgrade and not revoke_auto:
        return False
    policy=dict(flow.policy,review_inventory=assets)
    if upgrade:
        policy.update(approval="ciso",production=True,admin=True)
        incident.priority,incident.severity,incident.risk_score="P1","critical",max(90,incident.risk_score)
        policy["tags"]=["P1"]+[t for t in policy.get("tags",[]) if t not in {"P1","P2","P3","P4"}]
    flow.policy=policy
    incident.updated_at=now()
    audit(db,flow,"automation","authority_changed",json.dumps({"approval":policy["approval"],"inventory":assets}))
    enqueue(db,flow,"notify",reason="Review authority changed")
    stakeholders.route(db,flow,incident)
    enqueue(db,flow,"ticket",event="authority_changed")
    return True


def request_response(db,flow,kind,actor):
    # Reuse the same external request ID if earlier delivery may have reached the provider.
    held=db.query(Job).filter_by(case_id=flow.id,kind=kind,state="held").first()
    if held:
        held.body=dict(policy=flow.policy,approved_by=actor)
        held.state,held.due,held.attempts="queued",now(),0
    else:
        enqueue(db,flow,kind,policy=flow.policy,approved_by=actor)


class Decision(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    revision: int
    action: Literal["flag_breach","assign","note","approve","reject","escalate","remediate","recover","close","retry","review","run"]
    comment: str = Field(min_length=2,max_length=2000)
    template: str | None = None
    provider_action_id: uuid.UUID | None = None
    classification: Literal["true_positive","false_positive","benign_positive"] | None = None


@router.post("/cases/{case_id}/decisions")
def decide(case_id:int, data:Decision, request:Request, db:Session=Depends(get_db)):
    flow=db.query(Workflow).filter_by(id=case_id).with_for_update().first()
    if not flow:
        raise HTTPException(404,"Case not found")
    if flow.revision!=data.revision or flow.stage=="closed":
        raise HTTPException(409,"Refresh the case before acting")
    role,actor=request.state.role,request.state.actor
    action=data.action
    if role not in ("admin","analyst","ciso") and not (role=="operator" and action in ("retry","run")):
        raise HTTPException(403,"Analyst access required")
    if action=="run" and role!="operator":
        raise HTTPException(403,"Playbook operator required")
    allowed={"pending":["approve","reject"],"investigating":["review","run"],"escalated":["review"],
             "isolated":["remediate"],"remediation":["recover"],"recovery_review":["close"],"failed":["retry"]}
    if action not in allowed.get(flow.stage,[]) + ["note","assign","flag_breach"] and not (
            action=="escalate" and flow.stage in ("investigating","pending","recovery_review")):
        raise HTTPException(409,"Invalid transition")
    incident=db.get(Incident,case_id)
    alerts=db.query(Alert).filter_by(incident_id=case_id).all()
    if action in ("approve","recover") and refresh_authority(db,flow,incident):
        commit(db)
        raise HTTPException(409,"Inventory changed. Refresh the case for CISO review.")
    previous=flow.stage
    flow.revision+=1
    if action=="run":
        rule=template(data.template)
        if not rule or flow.policy["actions"] or len(flow.policy["targets"])!=1:
            raise HTTPException(409,"Select a reviewed playbook for one unhandled alert")
        target=flow.policy["targets"][0]
        actions=[a for a in rule["actions"] if not (a=="block_source" and not target.get("source_ip"))
                 and not (a=="block_c2" and not target.get("c2"))]
        if not actions:
            raise HTTPException(409,"No applicable actions")
        flow.policy={**flow.policy,"actions":actions,"name":rule["name"],"hours":rule["hours"],
                     "version":catalog["version"],"operator":actor}
        flow.owner=rule["team"]
        flow.stage="pending"
        for a in alerts:
            a.status="awaiting_approval"
            run=PlaybookExecution(alert_id=a.id,playbook_name=rule["name"],execution_status="pending")
            db.add(run)
            db.flush()
            db.add(PlaybookAction(execution_id=run.id,step_number=1,action="manual_request",status="pending",
                                  details=json.dumps(flow.policy)))
        audit(db,flow,actor,"manual_request",json.dumps(flow.policy))
        enqueue(db,flow,"notify",priority=incident.priority)
    if action=="flag_breach":
        if incident.priority!="P1" or db.query(Job.id).filter_by(case_id=case_id,kind="teams_legal").first():
            raise HTTPException(409,"Requires a P1 incident without a prior Legal notification")
        stakeholders.route(db,flow,incident,True)
    if action=="assign":
        flow.owner=data.comment[:100]
    if action in ("approve","reject","escalate"):
        if action=="approve" and flow.policy.get("operator")==actor:
            raise HTTPException(403,"Independent approval required")
        if action=="approve" and flow.policy["approval"]=="ciso" and role!="ciso":
            raise HTTPException(403,"CISO approval required")
        for a in alerts:
            if a.status=="awaiting_approval":
                db.add(ApprovalDecision(alert_id=a.id,decision={"approve":"approved","reject":"rejected","escalate":"escalated"}[action],analyst=actor,comments=data.comment))
                a.status="investigating"
        if action=="approve":
            flow.stage="responding"
            request_response(db,flow,"contain",actor)
        else:
            flow.stage="escalated"
            flow.owner="Tier 3"
            enqueue(db,flow,"notify",priority=incident.priority)
    if action=="retry":
        job=db.query(Job).filter(Job.case_id==case_id,Job.kind.in_(["contain","recover"]),Job.state=="failed").order_by(Job.id.desc()).first()
        if not job:
            raise HTTPException(409,"No failed action")
        if flow.policy.get("provider")=="defender":
            if role!="ciso":
                raise HTTPException(403,"CISO review required to resume Defender")
            if data.provider_action_id:
                if not db.get(defender.Dispatch,job.token):
                    raise HTTPException(409,"No submitted operation to reconcile")
                job.body={**job.body,"machine_action":str(data.provider_action_id)}
                audit(db,flow,actor,"action_reconciliation",str(data.provider_action_id))
        job.attempts,job.state,job.due=0,"queued",now()
        flow.stage="responding" if job.kind=="contain" else "recovering"
    if action=="remediate":
        flow.stage="remediation"
        flow.review_after=now()+timedelta(hours=flow.policy["hours"])
    if action=="recover":
        if role!="ciso" and flow.policy["approval"]=="ciso":
            raise HTTPException(403,"CISO approval required")
        if flow.policy["mode"]=="live" and now()<flow.review_after:
            raise HTTPException(409,"Monitoring window still active")
        flow.stage="recovering"
        request_response(db,flow,"recover",actor)
    if action=="review":
        flow.stage="recovery_review"
    if action=="close":
        if not data.classification:
            raise HTTPException(422,"Select a classification")
        flow.stage,flow.closed,flow.classification,flow.correlation="closed",now(),data.classification,None
        incident.status="closed"
        for a in alerts:
            a.status="closed"
        for run in db.query(PlaybookExecution).filter(PlaybookExecution.alert_id.in_([a.id for a in alerts])):
            if run.execution_status in ("pending","investigating"):
                run.execution_status,run.completed_at="manual_review",now()
    incident.updated_at=now()
    audit(db,flow,actor,action,data.comment)
    db.add(IncidentAction(incident_id=case_id,action=action,analyst=actor,comments=data.comment,previous_status=previous,new_status=flow.stage))
    enqueue(db,flow,"ticket",event=action)
    commit(db)
    db.refresh(flow)
    return flow


@router.get("/cases/{case_id}")
def detail(case_id:int,db:Session=Depends(get_db)):
    incident=db.get(Incident,case_id)
    if not incident:
        raise HTTPException(404,"Case not found")
    alerts=db.query(Alert).filter_by(incident_id=case_id).all()
    ids=[a.id for a in alerts]
    runs=db.query(PlaybookExecution).filter(PlaybookExecution.alert_id.in_(ids)).all()
    return dict(incident=incident,flow=db.get(Workflow,case_id),alerts=alerts,
        evidence=db.query(Evidence).filter(Evidence.id.in_(ids)).all(),
        intelligence=db.query(ThreatIntelligence).filter(ThreatIntelligence.alert_id.in_(ids)).all(),
        runs=runs,steps=db.query(PlaybookAction).filter(PlaybookAction.execution_id.in_([r.id for r in runs])).all(),
        timeline=db.query(Journal).filter_by(case_id=case_id).order_by(Journal.id).all(),
        jobs=[dict(id=j.id,kind=j.kind,state=j.state,attempts=j.attempts,receipt=j.receipt) for j in db.query(Job).filter_by(case_id=case_id)])


@router.get("/workspace")
def workspace(request:Request, db:Session=Depends(get_db), offset:int=Query(0,ge=0), q:str="",stage:str=""):
    query=db.query(Incident,Workflow).outerjoin(Workflow,Workflow.id==Incident.id)
    if stage:
        query=query.filter(Workflow.stage==stage)
    if q:
        query=query.filter(Incident.title.icontains(q,autoescape=True)| Incident.description.icontains(q,autoescape=True) |
                           Workflow.owner.icontains(q,autoescape=True))
    cases=[dict(incident=i,flow=w) for i,w in query.order_by(Incident.updated_at.desc(),Incident.id.desc()).offset(offset).limit(50)]
    return dict(actor=request.state.actor,role=request.state.role,cases=cases,total=query.count(),rules=catalog,
        stages=dict(db.query(Workflow.stage,func.count()).group_by(Workflow.stage).all()),
        severity=dict(db.query(Alert.severity,func.count()).group_by(Alert.severity).all()),
        jobs=dict(db.query(Job.state,func.count()).group_by(Job.state).all()),
        failures=[dict(job=j.id,case=j.case_id,kind=j.kind,attempts=j.attempts,error=j.receipt)
                  for j in db.query(Job).filter_by(state="failed").order_by(Job.id.desc()).offset(offset).limit(50)],
        connectors={"Context":bool(os.getenv("CONTEXT_URL") and os.getenv("CONTEXT_TOKEN")),
                    "Response":bool(os.getenv("RESPONSE_URL") and os.getenv("RESPONSE_TOKEN")),
                    "Tickets":bool((os.getenv("TICKET_URL") and os.getenv("TICKET_TOKEN")) or all(
                        os.getenv(key) for key in ("JIRA_SITE","JIRA_PROJECT","JIRA_NAMESPACE"))),
                    "Slack decisions":os.getenv("SLACK_INTERACTIVE")=="true" and all(os.getenv(key) for key in ("SLACK_SIGNING_SECRET","SLACK_APP_ID",
                        "SLACK_CHANNEL_ID","SLACK_TEAM_ID","SLACK_REVIEWERS")) and bool(settings.notification_webhook_url),
                    "Notifications":bool(settings.notification_webhook_url),
                    "VirusTotal":bool(settings.virustotal_api_key)},
        audit=db.query(Journal).order_by(Journal.id.desc()).offset(offset).limit(50).all(),
        intelligence=db.query(ThreatIntelligence).order_by(ThreatIntelligence.id.desc()).offset(offset).limit(50).all(),
        alerts=[dict(id=a.id,source=a.source,event_type=a.event_type,severity=a.severity,priority=a.priority,status=a.status,incident_id=a.incident_id) for a in db.query(Alert).order_by(Alert.id.desc()).offset(offset).limit(50)],
        mode="Defender enabled" if os.getenv("MDE_ENABLED")=="true" else (
            "live" if os.getenv("RESPONSE_URL") else "simulation"))


@router.get("/metrics")
def metrics(db:Session=Depends(get_db),month:str|None=None,mode:Literal["all","simulation","live"]="all"):
    try:
        start=datetime.strptime(month,"%Y-%m") if month else now().replace(day=1,hour=0,minute=0,second=0,microsecond=0)
        end=(start+timedelta(days=32)).replace(day=1)
        quarter=start.replace(month=1+3*((start.month-1)//3))
        qend=(quarter+timedelta(days=94)).replace(day=1)
    except (ValueError,OverflowError):
        raise HTTPException(422,"Enter a valid UTC month in YYYY-MM format")
    criteria=[] if mode=="all" else [Workflow.policy["mode"].as_string()==mode]
    def mean(values):
        return round(sum(v.total_seconds() for v in values)/len(values)/60,2) if values else None
    def pct(values):
        return round(100*sum(values)/len(values),2) if values else None
    cases=db.query(Workflow.id,Workflow.closed,Incident.created_at,Incident.priority,
        Workflow.policy["mode"].as_string(),Workflow.policy["name"].as_string()
        ).join(Incident,Incident.id==Workflow.id).filter(Incident.created_at>=start,Incident.created_at<end,*criteria).all()
    rows=db.query(Alert.created_at,Alert.timestamp,Workflow.classification).join(Workflow,
        Workflow.id==Alert.incident_id).filter(Alert.created_at>=start,Alert.created_at<end,*criteria).all()
    resolved=db.query(Workflow.closed,Incident.created_at,Incident.priority).join(Incident,
        Incident.id==Workflow.id).filter(Workflow.closed>=start,Workflow.closed<end,*criteria).all()
    # Count approvals once per case decision, irrespective of how many alerts were grouped.
    from sqlalchemy.orm import aliased
    pause=aliased(Journal)
    paused_at=db.query(func.max(pause.at)).filter(pause.case_id==Journal.case_id,pause.id<Journal.id,
        pause.event.in_(["pending","manual_request","contain.held","authority_changed"])).correlate(Journal).scalar_subquery()
    approvals=db.query(Journal.at,paused_at).join(Workflow,Workflow.id==Journal.case_id).join(
        Incident,Incident.id==Workflow.id).filter(Incident.priority=="P1",Journal.event=="approve",
        Journal.at>=start,Journal.at<end,*criteria).all()
    jobs=db.query(Job.case_id,Job.state,Job.body["approved_by"].as_string()).join(
        Workflow,Workflow.id==Job.case_id).join(Incident,Incident.id==Workflow.id).filter(
        Job.kind=="contain",Job.state.in_(["completed","failed"]),Incident.created_at>=start,
        Incident.created_at<end,Workflow.policy["mode"].as_string()=="live",*criteria).all()
    automatic={key for key,state,actor in jobs if state=="completed" and actor=="automation"}
    feedback=quarterly(db,quarter,qend,mode)
    # Last observed execution step per alert, limited to completed live response work.
    outcomes=db.query(PlaybookExecution.execution_status).join(Alert,Alert.id==PlaybookExecution.alert_id).join(
        Workflow,Workflow.id==Alert.incident_id).filter(PlaybookExecution.completed_at>=start,
        PlaybookExecution.completed_at<end,PlaybookExecution.execution_status.in_(["completed","failed"]),
        Workflow.policy["mode"].as_string()=="live",*criteria).all()
    return {
        "month_UTC":start.strftime("%Y-%m"),"mode":mode,
        "alerts":len(rows),"unclassified_alerts":sum(label is None for _,_,label in rows),
        "closed_cases":len(resolved),
        "detection_delay_min":mean([created-observed for created,observed,_ in rows if observed<=created]),
        **{p+"_MTTR_min":mean([closed-created for closed,created,priority in resolved if priority==p]) for p in ("P1","P2")},
        "false_positive_pct":pct([label=="false_positive" for _,_,label in rows]),
        "P1_approval_min":mean([decision-pending for decision,pending in approvals if pending and decision>=pending]),
        "P1_coverage_pct":pct([name!="Manual investigation" for _,_,_,p,_,name in cases if p=="P1"]),
        **{p+"_auto_contained_pct":pct([key in automatic for key,_,_,priority,m,_ in cases
            if priority==p and m=="live"]) for p in ("P1","P3")},
        "live_containment_success_pct":pct([state=="completed" for _,state,_ in jobs]),
        "live_playbook_success_pct":pct([state=="completed" for state, in outcomes]),
        "quarter":f"{quarter.year} Q{1+(quarter.month-1)//3}",
        "quarterly_labeled_samples":sum(r["samples"] for r in feedback),
        "disagreement":feedback,
    }


class RetryDelivery(BaseModel):
    reason: str = Field(min_length=3,max_length=500)


@router.post("/deliveries/{job_id}/retry")
def retry_delivery(job_id:int, data:RetryDelivery, request:Request, db:Session=Depends(get_db)):
    if request.state.role not in ("operator","admin"):
        raise HTTPException(403,"Operator access required")
    job=db.query(Job).filter_by(id=job_id).with_for_update().first()
    if not job or job.state!="failed" or job.kind not in ("notify","ticket",*stakeholders.AUDIENCES):
        raise HTTPException(409,"Only failed notification and ticket deliveries can be replayed")
    flow=db.get(Workflow,job.case_id)
    job.state,job.attempts,job.due="queued",0,now()
    audit(db,flow,request.state.actor,"redelivery",f"{job.kind} #{job.id} {data.reason}")
    commit(db)
    return {"state":"queued"}
