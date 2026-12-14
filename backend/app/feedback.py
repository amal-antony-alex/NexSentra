"""Case-linked learning records. Decisions and recommendations never overwrite earlier work."""
from datetime import datetime, timezone
import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Column, String, Integer, ForeignKey, DateTime, JSON, func, case, or_
from sqlalchemy.orm import Session

from app.database.database import Base, get_db
from app.governance import Proposal, Review, compatible
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.workflow import Evidence, Workflow, Journal

router=APIRouter(prefix="/reviews")


def utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Finding(Base):
    __tablename__="case_findings"
    id=Column(Integer,primary_key=True)
    case_id=Column(Integer,ForeignKey("workflows.id"),index=True,nullable=False)
    actor=Column(String(100),nullable=False)
    role=Column(String(24),nullable=False)
    decision=Column(String(30),nullable=False)
    details=Column(JSON,nullable=False)
    recorded=Column(DateTime,default=utc,nullable=False)


class Submission(BaseModel):
    model_config=ConfigDict(extra="forbid",str_strip_whitespace=True)
    latest:int=Field(ge=0)
    decision:Literal["submit","return","verify"]
    findings:str=Field(min_length=8,max_length=3000)
    impact:str|None=Field(None,min_length=3,max_length=1000)
    gap:str|None=Field(None,min_length=3,max_length=1000)
    follow_up:str|None=Field(None,min_length=3,max_length=1000)
    owner:str|None=Field(None,min_length=2,max_length=100)
    disposition:Literal["retain","tune","new_rule"]|None=None
    change_ref:str|None=Field(None,min_length=3,max_length=200)
    proposal_id:int|None=Field(None,gt=0)


def human_close():
    return (Journal.case_id==Workflow.id) & (Journal.event=="close")


def quarterly(db,start,end,mode='all'):
    # Group by the playbook at prediction time, falling back to the case for older evidence.
    predicted=Evidence.context["prediction"].as_string()
    name=func.coalesce(Evidence.context["predicted_by"].as_string(),Workflow.policy["name"].as_string())
    query=db.query(name,func.count(Evidence.id),func.sum(case((predicted!=Workflow.classification,1),else_=0))
        ).select_from(Evidence).join(Alert,Alert.id==Evidence.id).join(Workflow,Workflow.id==Alert.incident_id)
    if mode!='all':
        query=query.filter(Workflow.policy['mode'].as_string()==mode)
    samples=query.filter(Workflow.closed>=start,Workflow.closed<end,predicted.isnot(None),
        db.query(Journal.id).filter(human_close()).exists()).group_by(name).all()
    return [dict(playbook=label,samples=n,disagreements=wrong,percent=round(100*wrong/n,2),
                 review_required=wrong*100>15*n) for label,n,wrong in samples]


def eligible(db):
    mismatched=db.query(Evidence.id).join(Alert,Alert.id==Evidence.id).filter(
        Alert.incident_id==Workflow.id,Evidence.context["prediction"].as_string()!=Workflow.classification).exists()
    return db.query(Workflow,Incident).join(Incident,Incident.id==Workflow.id).filter(
        Workflow.closed.isnot(None),db.query(Journal.id).filter(human_close()).exists(),
        or_(Incident.priority.in_(["P1","P2"]),Workflow.classification=="false_positive",
            (Workflow.classification=="true_positive") & (Workflow.policy["name"].as_string()=="Manual investigation"),
            mismatched))


@router.get("")
def queue(state:Literal["open","verified","all"]="open",offset:int=Query(0,ge=0),db:Session=Depends(get_db)):
    query=eligible(db)
    verified=db.query(Finding.id).filter(Finding.case_id==Workflow.id,Finding.decision=="verify").exists()
    if state!="all":
        query=query.filter(verified if state=="verified" else ~verified)
    total=query.count()
    cases=query.order_by(Workflow.closed.desc(),Workflow.id.desc()).offset(offset).limit(25).all()
    ids=[flow.id for flow,_ in cases]
    history=db.query(Finding).filter(Finding.case_id.in_(ids)).order_by(Finding.id).all()
    events=db.query(Alert.incident_id,Alert.source,Alert.event_type).filter(Alert.incident_id.in_(ids)).distinct().all()
    rows=[]
    for flow,incident in cases:
        notes=[entry for entry in history if entry.case_id==flow.id]
        status={"verify":"verified","return":"returned","submit":"submitted"}[notes[-1].decision] if notes else "open"
        rows.append(dict(case_id=flow.id,title=incident.title,priority=incident.priority,classification=flow.classification,
            closed=flow.closed,playbook=flow.policy["name"],history=notes,state=status,
            detections=[{"source":s,"event_type":e} for i,s,e in events if i==flow.id]))
    return {"total":total,"rows":rows}


@router.post("/{case_id}")
def record(case_id:int,data:Submission,request:Request,db:Session=Depends(get_db)):
    role,actor=request.state.role,request.state.actor
    if role not in ("analyst","admin","ciso","owner","contributor"):
        raise HTTPException(403,"Investigator or reviewer role required")
    pair=eligible(db).filter(Workflow.id==case_id).with_for_update().first()
    if not pair:
        raise HTTPException(404,"No eligible closed incident")
    flow,incident=pair
    previous=db.query(Finding).filter_by(case_id=case_id).order_by(Finding.id.desc()).first()
    if data.latest!=(previous.id if previous else 0) or (previous and previous.decision=="verify"):
        raise HTTPException(409,"Refresh this review")
    if data.decision=="submit":
        if role=="contributor":
            raise HTTPException(403,"Contributors verify recommendations")
        if previous and previous.decision=="submit":
            raise HTTPException(409,"Awaiting independent verification")
        if not all([data.impact,data.gap,data.follow_up,data.owner,data.disposition]):
            raise HTTPException(422,"Record impact, detection gap, corrective action, owner and disposition")
        if data.disposition=="retain" and (data.proposal_id or data.change_ref):
            raise HTTPException(422,"A retained rule cannot include a change")
        if data.disposition!="retain" and not (data.change_ref or data.proposal_id):
            raise HTTPException(422,"Include the reviewed change reference or linked playbook proposal")
        if data.proposal_id:
            proposal=db.get(Proposal,data.proposal_id)
            if not proposal or not db.query(Alert.id).filter_by(incident_id=case_id,source=proposal.source,
                                                               event_type=proposal.event_type).first():
                raise HTTPException(422,"Proposal must match an alert in this incident")
    else:
        if not previous or previous.decision!="submit":
            raise HTTPException(409,"No submission awaiting review")
        if role not in ("contributor","ciso") or actor==previous.actor:
            raise HTTPException(403,"An independent contributor or CISO must decide")
        if data.model_fields_set-{"latest","decision","findings"}:
            raise HTTPException(422,"Return or verify with a review note only")
        linked=previous.details.get("proposal_id")
        if data.decision=="verify" and linked:
            prop=db.get(Proposal,linked)
            latest=db.query(Review).filter_by(proposal_id=linked).order_by(Review.id.desc()).first()
            if not latest or latest.decision!="attach" or not compatible(prop):
                raise HTTPException(409,"Linked proposal is not active")
    details=data.model_dump(exclude={"latest","decision"},exclude_none=True)
    if "\\u0000" in json.dumps(details):
        raise HTTPException(422,"Invalid characters")
    entry=Finding(case_id=case_id,actor=actor,role=role,decision=data.decision,details=details)
    db.add(entry)
    db.add(Journal(case_id=case_id,actor=actor,event="review_"+data.decision,detail=json.dumps(details)))
    from app.operations import enqueue
    enqueue(db,flow,"ticket",event="review_"+data.decision)
    db.commit()
    db.refresh(entry)
    return entry
