"""Append-only, versioned intelligence and inventory. An edition replaces one feed."""
from datetime import datetime, timezone, timedelta
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, JSON, UniqueConstraint, func, text
from sqlalchemy.orm import Session

from app.database.database import Base, get_db
from app.models.alert import Alert
from app.models.workflow import Evidence
from app.models.threat_intelligence import ThreatIntelligence

router=APIRouter(prefix="/reference")
KINDS={"ip-src":"ips","ip-dst":"ips","domain":"domains","hostname":"domains",
       "md5":"hashes","sha1":"hashes","sha256":"hashes","url":"urls"}
GROUPS={"ips":"ip","domains":"domain","hashes":"hash","urls":"url"}


def utc():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Edition(Base):
    __tablename__="reference_editions"
    id=Column(Integer,primary_key=True)
    kind=Column(String(20),nullable=False)
    source=Column(String(60),nullable=False)
    version=Column(Integer,nullable=False)
    actor=Column(String(100),nullable=False)
    recorded=Column(DateTime,default=utc,nullable=False)
    expires=Column(DateTime,nullable=False)
    count=Column(Integer,nullable=False)
    checksum=Column(String(64),nullable=False)
    __table_args__=(UniqueConstraint("kind","source","version"),)


class Entry(Base):
    __tablename__="reference_entries"
    id=Column(Integer,primary_key=True)
    edition=Column(Integer,ForeignKey("reference_editions.id"),nullable=False,index=True)
    category=Column(String(20),nullable=False)
    value=Column(String(900),nullable=False,index=True)
    detail=Column(JSON,nullable=False)


class Asset(BaseModel):
    model_config=ConfigDict(extra="forbid",str_strip_whitespace=True)
    entity:str=Field(min_length=1,max_length=200)
    owner:str=Field(min_length=1,max_length=150)
    service:str=Field(min_length=1,max_length=150)
    criticality:Literal["production","standard","low"]
    privilege:Literal["admin","standard"]
    os:str|None=Field(None,max_length=120)
    patch_level:str|None=Field(None,max_length=120)


class Indicator(BaseModel):
    model_config=ConfigDict(extra="forbid",str_strip_whitespace=True)
    category:Literal["ips","domains","hashes","urls"]
    value:str=Field(min_length=1,max_length=900)
    reputation:Literal["suspicious","malicious"]
    reference:str=Field("custom",max_length=100)

    @model_validator(mode="after")
    def validate_value(self):
        if len(self.value.encode())>900:
            raise ValueError("Value too long")
        if self.category=="ips":
            self.value=str(ip_address(self.value))
        if self.category in ("domains","hashes"):
            self.value=self.value.lower()
        if self.category=="domains" and not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}",self.value):
            raise ValueError("Expected a domain")
        if self.category=="hashes" and not re.fullmatch("[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}",self.value):
            raise ValueError("Expected a file hash")
        if self.category=="urls" and not re.fullmatch(r"https?://[^\s]+",self.value):
            raise ValueError("Expected an HTTP URL")
        return self


class Batch(BaseModel):
    model_config=ConfigDict(extra="forbid")
    version:int=Field(ge=1,le=2147483647)
    valid_hours:int=Field(ge=1,le=2160)
    source:str=Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,59}$")


class Inventory(Batch):
    assets:list[Asset]=Field(max_length=5000)


class Watchlist(Batch):
    indicators:list[Indicator]=Field(max_length=5000)


class MispEvent(BaseModel):
    uuid:str=Field(min_length=1,max_length=64)
    published:bool
    Attribute:list[dict]=Field(max_length=5000)


class MispBatch(Batch):
    Event:MispEvent


class StixBatch(Batch):
    bundle:dict


def active(db,kind):
    latest=db.query(func.max(Edition.id)).filter(Edition.kind==kind).group_by(Edition.source)
    return db.query(Edition).filter(Edition.id.in_(latest),Edition.expires>utc())


def save(db,request,batch,kind,values):
    if request.state.role!="admin":
        raise HTTPException(403,"Administrator required")
    if len({(category,value) for category,value,_ in values})!=len(values):
        raise HTTPException(422,"Duplicate items within snapshot")
    raw=json.dumps(batch.model_dump(),sort_keys=True)
    if "\\u0000" in raw or len(raw)>5000000:
        raise HTTPException(422,"Invalid or oversized snapshot")
    checksum=sha256(raw.encode()).hexdigest()
    if db.bind.dialect.name=="postgresql":
        key=int(sha256((kind+batch.source).encode()).hexdigest()[:15],16)
        db.execute(text("SELECT pg_advisory_xact_lock(:key)"),{"key":2**62+key})
    previous=db.query(Edition).filter_by(kind=kind,source=batch.source).order_by(Edition.version.desc()).first()
    if previous and previous.version>=batch.version:
        if previous.checksum==checksum:
            return previous
        raise HTTPException(409,"Supply a newer version for this source")
    row=Edition(kind=kind,source=batch.source,actor=request.state.actor,version=batch.version,
        expires=utc()+timedelta(hours=batch.valid_hours),count=len(values),checksum=checksum)
    db.add(row)
    db.flush()
    db.add_all(Entry(edition=row.id,category=k,value=v,detail=d) for k,v,d in values)
    db.commit()
    db.refresh(row)
    return row


@router.post("/assets")
def inventory(batch:Inventory,request:Request,db:Session=Depends(get_db)):
    return save(db,request,batch,"assets",[("entity",a.entity.lower(),a.model_dump()) for a in batch.assets])


@router.post("/indicators")
def watchlist(batch:Watchlist,request:Request,db:Session=Depends(get_db)):
    return save(db,request,batch,"indicators",[(i.category,i.value,i.model_dump()) for i in batch.indicators])


@router.post("/misp")
def misp(batch:MispBatch,request:Request,db:Session=Depends(get_db)):
    event=batch.Event
    if not event.published:
        raise HTTPException(422,"Only published MISP events may be imported")
    rows={}
    try:
        for attr in event.Attribute:
            kind=KINDS.get(attr.get("type"))
            if (not kind or attr.get("to_ids") not in [True,"1","true"]
                    or attr.get("deleted",False) not in [False,"0","false"]):
                continue
            item=Indicator(category=kind,value=attr["value"],reputation="suspicious",reference=event.uuid)
            rows[(kind,item.value)]=item.model_dump()
    except (ValidationError,KeyError,TypeError):
        raise HTTPException(422,"Invalid MISP indicator") from None
    return save(db,request,batch,"misp",[(k,v,d) for (k,v),d in rows.items()])


def stix_datetime(value):
    if not isinstance(value,str) or len(value)>64:
        raise ValueError()
    parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    if parsed.tzinfo is None:
        raise ValueError()
    return parsed.astimezone(timezone.utc)


def stix_indicator(obj,now):
    if (not isinstance(obj,dict) or obj.get("type")!="indicator" or obj.get("spec_version")!="2.1"
            or not isinstance(obj.get("id"),str)
            or not stix_id(obj["id"],"indicator--")
            or obj.get("pattern_type")!="stix"):
        raise ValueError()
    if obj.get("revoked") is True:
        return None
    start=stix_datetime(obj.get("valid_from"))
    end=stix_datetime(obj["valid_until"]) if obj.get("valid_until") is not None else None
    if end is not None and end<=start:
        raise ValueError()
    if start>now or (end is not None and end<=now):
        return None
    pattern=obj.get("pattern")
    patterns=(
        (r"\[\s*(ipv4-addr|ipv6-addr):value\s*=\s*'([^'\\]+)'\s*\]", "ip"),
        (r"\[\s*domain-name:value\s*=\s*'([^'\\]+)'\s*\]", "domain"),
        (r"\[\s*url:value\s*=\s*'([^'\\]+)'\s*\]", "url"),
        (r"\[\s*file:hashes\.'(MD5|SHA-1|SHA-256)'\s*=\s*'([a-fA-F0-9]+)'\s*\]", "hash"),
    )
    category=None
    value=None
    for expression,kind in patterns:
        match=re.fullmatch(expression,pattern or "")
        if match:
            category=({"ip":"ips","domain":"domains","url":"urls","hash":"hashes"}[kind])
            if kind=="hash":
                algorithm,raw=match.groups()
                expected={"MD5":32,"SHA-1":40,"SHA-256":64}[algorithm]
                if len(raw)!=expected:
                    raise ValueError()
                value=raw.lower()
            elif kind=="ip":
                value=str(ip_address(match.group(2)))
            else:
                value=match.group(1).lower() if kind=="domain" else match.group(1)
            break
    if category is None:
        raise ValueError()
    confidence=obj.get("confidence",50)
    if type(confidence) is not int or not 0<=confidence<=100:
        raise ValueError()
    item=Indicator(category=category,value=value,
        reputation="malicious" if confidence>=70 else "suspicious",reference=obj["id"])
    return item,dict(stix_id=obj["id"],confidence=confidence,valid_from=start.isoformat(),
        valid_until=end.isoformat() if end is not None else None,labels=obj.get("labels",[]))


def stix_id(value,prefix):
    if not value.startswith(prefix):
        return False
    raw=value[len(prefix):]
    try:
        return str(UUID(raw))==raw
    except (ValueError,AttributeError):
        return False


@router.post("/stix")
def stix(batch:StixBatch,request:Request,db:Session=Depends(get_db)):
    bundle=batch.bundle
    if (not isinstance(bundle,dict) or bundle.get("type")!="bundle"
            or not isinstance(bundle.get("id"),str)
            or not stix_id(bundle["id"],"bundle--")
            or not isinstance(bundle.get("objects"),list) or len(bundle["objects"])>5000):
        raise HTTPException(422,"Expected a STIX 2.1 indicator bundle")
    timestamp=utc().replace(tzinfo=timezone.utc)
    values={}
    try:
        for obj in bundle["objects"]:
            if isinstance(obj,dict) and obj.get("type")!="indicator":
                continue
            parsed=stix_indicator(obj,timestamp)
            if parsed is not None:
                item,detail=parsed
                values[(item.category,item.value)]=dict(**item.model_dump(),**detail)
    except (ValidationError,KeyError,TypeError,ValueError,OverflowError):
        raise HTTPException(422,"Unsupported or invalid STIX indicator pattern") from None
    return save(db,request,batch,"stix",[(kind,value,detail)
        for (kind,value),detail in values.items()])


@router.get("")
def feeds(db:Session=Depends(get_db),before:int|None=None):
    q=db.query(Edition)
    if before:
        q=q.filter(Edition.id<before)
    ids={id for kind in ("misp","stix","indicators","assets") for id, in active(db,kind).with_entities(Edition.id)}
    return [dict(id=e.id,kind=e.kind,source=e.source,version=e.version,actor=e.actor,expires=e.expires,
                 count=e.count,checksum=e.checksum,active=e.id in ids)
            for e in q.order_by(Edition.id.desc()).limit(50)]


@router.get("/hunt")
def hunt(value:str=Query(min_length=1,max_length=900),before:int|None=None,db:Session=Depends(get_db)):
    q=db.query(Alert,Evidence).join(Evidence,Evidence.id==Alert.id).filter(
        (Evidence.entity==value.lower()) | Alert.id.in_(db.query(ThreatIntelligence.alert_id).filter(
            ThreatIntelligence.ioc_value.in_([value,value.lower()]))))
    if before:
        q=q.filter(Alert.id<before)
    return [dict(alert=a.id,case=a.incident_id,entity=e.entity,event=a.event_type,observed=a.timestamp,priority=a.priority)
            for a,e in q.order_by(Alert.id.desc()).limit(50)]


def lookup(db,entity,iocs):
    assets=[]
    for item,feed in db.query(Entry,Edition).join(Edition).filter(Entry.value==entity,
            Entry.edition.in_(active(db,"assets").with_entities(Edition.id))):
        assets.append({**item.detail,"edition":feed.id,"source":feed.source})
    hits=[]
    requested={(k,v) for k,values in iocs.items() for v in values[:1000] if len(v.encode())<=900}
    if requested:
        for kind in ("misp","stix","indicators"):
            for item,feed in db.query(Entry,Edition).join(Edition).filter(
                    Entry.value.in_([v for k,v in requested]),Entry.edition.in_(active(db,kind).with_entities(Edition.id))):
                if (item.category,item.value) in requested:
                    valid_until=item.detail.get("valid_until")
                    if not valid_until or datetime.fromisoformat(valid_until).replace(tzinfo=None)>utc():
                        hits.append({**item.detail,"source":kind+"/"+feed.source,"edition":feed.id})
    return assets,hits
