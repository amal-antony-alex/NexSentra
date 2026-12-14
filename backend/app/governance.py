"""Two-person approval for routing custom vendor event types to reviewed templates."""
from datetime import datetime
import hashlib
import json
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, text
from sqlalchemy.orm import Session

from app.database.database import Base, get_db

catalog = json.loads(Path(__file__).with_name("policies.json").read_text())
router = APIRouter(prefix="/rules")


class Proposal(Base):
    __tablename__="rule_proposals"
    id=Column(Integer,primary_key=True)
    source=Column(String(100),nullable=False,index=True)
    event_type=Column(String(100),nullable=False)
    owner=Column(String(100),nullable=False)
    definition=Column(JSON,nullable=False)
    reason=Column(String(500),nullable=False)
    created=Column(DateTime,default=datetime.utcnow,nullable=False)


class Review(Base):
    __tablename__="rule_reviews"
    id=Column(Integer,primary_key=True)
    proposal_id=Column(Integer,ForeignKey("rule_proposals.id"),nullable=False,index=True)
    decision=Column(String(20),nullable=False)
    reviewer=Column(String(100),nullable=False)
    reason=Column(String(500),nullable=False)
    created=Column(DateTime,default=datetime.utcnow,nullable=False)


class Rationale(BaseModel):
    model_config=ConfigDict(str_strip_whitespace=True,extra="forbid")
    reason:str=Field(min_length=5,max_length=500)


class Draft(Rationale):
    source:str=Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,99}$")
    event_type:str=Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,99}$")
    template:str=Field(min_length=2,max_length=100)
    team:str=Field(min_length=2,max_length=60,pattern=r"^[a-zA-Z0-9 _.-]+$")


class Verdict(Rationale):
    decision:Literal["attach","reject","detach"]


def template(name):
    return next((r for r in catalog["rules"] if r["name"]==name),None)


def compatible(row):
    return (row.definition["version"]==catalog["version"] and
            template(row.definition["rule"]["name"])==row.definition["rule"] and
            not any(row.event_type in r["events"] for r in catalog["rules"]))


def current(db,source,event_type):
    last=db.query(Review,Proposal).join(Proposal,Proposal.id==Review.proposal_id).filter(
        Proposal.source==source,Proposal.event_type==event_type,Review.decision.in_(["attach","detach"])
    ).order_by(Review.id.desc()).first()
    if last and last[0].decision=="attach":
        return last[1]


def match(db,source,event_type):
    builtin=next((r for r in catalog["rules"] if event_type in r["events"]),None)
    if builtin:
        return builtin
    row=current(db,source,event_type)
    if row and compatible(row):
        return {**row.definition["rule"],"team":row.definition["team"],"proposal_id":row.id}


@router.get("")
def rules(db:Session=Depends(get_db),before:int|None=None):
    query=db.query(Proposal)
    if before:
        query=query.filter(Proposal.id<before)
    rows=query.order_by(Proposal.id.desc()).limit(50).all()
    reviews=db.query(Review).filter(Review.proposal_id.in_([r.id for r in rows])).order_by(Review.id).all()
    result=[]
    for row in rows:
        history=[r for r in reviews if r.proposal_id==row.id]
        state=history[-1].decision if history else "pending"
        if state in ("pending","attach") and not compatible(row):
            state="expired"
        result.append(dict(proposal=row,reviews=history,state=state))
    return result


@router.post("")
def propose(data:Draft,request:Request,db:Session=Depends(get_db)):
    if request.state.role!="owner":
        raise HTTPException(403,"Owner required")
    rule=template(data.template)
    if not rule or any(data.event_type in r["events"] for r in catalog["rules"]):
        raise HTTPException(422,"Choose a reviewed template and a custom event type")
    row=Proposal(source=data.source,event_type=data.event_type,owner=request.state.actor,
        definition=dict(rule=rule,team=data.team,version=catalog["version"]),reason=data.reason)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@router.post("/{proposal_id}/reviews")
def review(proposal_id:int,data:Verdict,request:Request,db:Session=Depends(get_db)):
    if request.state.role!="contributor":
        raise HTTPException(403,"Contributor required")
    row=db.get(Proposal,proposal_id)
    if not row:
        raise HTTPException(404,"Proposal not found")
    if row.owner==request.state.actor:
        raise HTTPException(403,"Independent review required")
    if db.bind.dialect.name=="postgresql":
        key=hashlib.sha256(json.dumps([row.source,row.event_type]).encode()).hexdigest()
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"),{"k":2**61+int(key[:15],16)})
    active=current(db,row.source,row.event_type)
    if data.decision=="detach":
        if not active or active.id!=row.id:
            raise HTTPException(409,"No active attachment")
    elif db.query(Review).filter_by(proposal_id=row.id).first():
        raise HTTPException(409,"Already reviewed")
    elif data.decision=="attach" and (active or not compatible(row)):
        raise HTTPException(409,"Detach the current rule or propose a compatible version")
    record=Review(proposal_id=row.id,decision=data.decision,reason=data.reason,reviewer=request.state.actor)
    db.add(record)
    db.commit()
    db.refresh(record)
    return record
