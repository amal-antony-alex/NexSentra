"""Append-only provider events. Detection is separate from receipt."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from uuid import UUID
import json
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Column, DateTime, Index, Integer, JSON, String, text
from sqlalchemy.orm import Session

from app.database.database import Base, get_db
from app.operations import digest, now

router = APIRouter(prefix="/events")
Source = Literal["m365", "cloudtrail", "gcp", "cef"]


class Event(Base):
    __tablename__ = "provider_events"
    __table_args__ = (Index("ix_events_received_source", "received", "source"),
                      Index("ix_events_entity_time", "entity", "observed"))
    id = Column(Integer, primary_key=True)
    fingerprint = Column(String(64), unique=True, nullable=False)
    checksum = Column(String(64), nullable=False)
    actor = Column(String(100), nullable=False)
    source = Column(String(24), nullable=False, index=True)
    scope = Column(String(250), nullable=False, index=True)
    entity = Column(String(200), nullable=False)
    event_type = Column(String(100), nullable=False, index=True)
    service = Column(String(250), nullable=False)
    outcome = Column(String(20), nullable=False)
    address = Column(String(45), index=True)
    observed = Column(DateTime, nullable=False, index=True)
    received = Column(DateTime, nullable=False, default=now)
    payload = Column(JSON, nullable=False)


class Batch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Source
    records: list[dict] = Field(min_length=1, max_length=100)


def field(value, length=200):
    if not isinstance(value, str) or not value.strip() or len(value.strip())>length:
        raise ValueError()
    return value.strip()


def parse_time(value, source):
    value = field(value, 64)
    if "T" not in value:
        raise ValueError()
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        if source != "m365":
            raise ValueError()
        stamp = stamp.replace(tzinfo=timezone.utc)
    stamp = stamp.astimezone(timezone.utc).replace(tzinfo=None)
    if stamp > now()+timedelta(minutes=5) or stamp.year < 1970:
        raise ValueError()
    return stamp


def address(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if re.fullmatch(r"\[.+\]:\d+|\d+\.\d+\.\d+\.\d+:\d+", value):
        value = value.rsplit(":",1)[0].strip("[]")
    try:
        return str(ip_address(value)) if "%" not in value else None
    except ValueError:
        return None


def cef(record):
    line = field(record["line"], 120000)
    if "\n" in line or "\r" in line:
        raise ValueError()
    # Parse exactly seven unescaped header separators. Extension values may contain pipes.
    header, buf, escaped = [], [], False
    for i, char in enumerate(line):
        if escaped:
            buf.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "|":
            header.append("".join(buf))
            buf.clear()
            if len(header)==7:
                break
        else:
            buf.append(char)
    version, vendor, product, _, signature, _, severity = header
    if version not in ("CEF:0","CEF:1") or severity.lower() not in (
            "unknown","low","medium","high","very-high",*map(str,range(11))):
        raise ValueError()
    ext = line[i+1:].strip()
    keys = list(re.finditer(r"(?:^| )([a-zA-Z][a-zA-Z0-9_.-]{0,80})=", ext))
    attrs = {}
    for pos, match in enumerate(keys):
        key = match.group(1)
        if key in attrs:
            raise ValueError()
        end = keys[pos+1].start() if pos+1<len(keys) else len(ext)
        attrs[key] = ext[match.end():end].strip().replace("\\=", "=").replace("\\\\","\\")
    outcome = {"allow":"allowed","accept":"allowed","deny":"blocked","drop":"blocked",
               "block":"blocked"}.get(attrs.get("act","").lower(),"unknown")
    entity = attrs.get("suser") or attrs.get("shost") or address(attrs.get("src")) or attrs.get("dhost")
    return (record["device"],record["id"],record["timestamp"],entity,signature,
            field(vendor)+"/"+field(product),attrs.get("src"),outcome)


def extract(source, r):
    if source=="cef":
        return cef(r)
    if source=="m365":
        result = str(r.get("ResultStatus","")).lower()
        outcome = {"success":"successful","succeeded":"successful","failed":"failed",
                   "failure":"failed"}.get(result,"unknown")
        return (r["OrganizationId"],r["Id"],r["CreationTime"],r.get("UserId") or r.get("UserKey"),
                r["Operation"],r["Workload"],r.get("ClientIP"),outcome)
    if source=="cloudtrail":
        user = r["userIdentity"]
        result = (r.get("responseElements") or {}).get("ConsoleLogin")
        outcome = "failed" if r.get("errorCode") or result=="Failure" else (
            "successful" if result=="Success" else "unknown")
        return (r.get("recipientAccountId") or user["accountId"],r["eventID"],r["eventTime"],
                user.get("arn") or user.get("principalId") or user.get("invokedBy"),
                r["eventName"],r["eventSource"],r.get("sourceIPAddress"),outcome)
    audit = r["protoPayload"]
    if audit["@type"]!="type.googleapis.com/google.cloud.audit.AuditLog":
        raise ValueError()
    identity = audit.get("authenticationInfo") or {}
    code = (audit.get("status") or {}).get("code")
    outcome = "unknown" if code is None else ("successful" if code==0 else "failed")
    return (r["logName"],r["insertId"],r["timestamp"],identity.get("principalEmail")
            or identity.get("principalSubject") or audit.get("resourceName"),audit["methodName"],
            audit["serviceName"],(audit.get("requestMetadata") or {}).get("callerIp"),outcome)


def normalize(source, record, actor):
    scope, uid, at, entity, action, service, ip, result = extract(source,record)
    scope = field(scope,250)
    observed = parse_time(at,source)
    identity = [source,scope,field(uid,512)]
    if source=="gcp":
        identity.append(at)
    kind = re.sub(r"[^a-z0-9_.-]+","_",field(action,250).lower()).strip("_")
    return Event(source=source,scope=scope,fingerprint=digest(identity),checksum=digest(record),
                 actor=actor,entity=field(field(entity).lower()),event_type=field(kind,100),
                 service=field(service,250),address=address(ip),outcome=result,
                 observed=observed,payload=record)


@router.post("")
def ingest_events(batch:Batch,request:Request,db:Session=Depends(get_db)):
    if request.state.role=="cef_collector" and batch.source!="cef":
        raise HTTPException(403,"Only CEF events permitted")
    if request.state.role=="m365_collector":
        if batch.source!="m365":
            raise HTTPException(403,"Only Microsoft 365 audit data permitted")
        try:
            if any("m365-"+str(UUID(r["OrganizationId"]))!=request.state.actor for r in batch.records):
                raise ValueError()
        except (KeyError,AttributeError,TypeError,ValueError):
            raise HTTPException(403,"Audit organization does not match collector")
    if request.state.role not in ("admin","automation","cef_collector","m365_collector"):
        raise HTTPException(403,"Event collector required")
    pending, order = {}, []
    total = 0
    for index, record in enumerate(batch.records):
        try:
            encoded = json.dumps(record,ensure_ascii=False,allow_nan=False).encode()
            total += len(encoded)
            if len(encoded)>250000 or total>2000000:
                raise HTTPException(413,"Event or batch exceeds size limit")
            if b"\\u0000" in encoded:
                raise ValueError()
            row = normalize(batch.source,record,request.state.actor)
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            raise HTTPException(422,f"Invalid {batch.source} event at index {index}")
        key = row.fingerprint
        if key in pending and pending[key].checksum != row.checksum:
            raise HTTPException(409,"Conflicting event identity within batch")
        pending[key] = row
        order.append(key)
    if db.bind.dialect.name=="postgresql":
        for lock in sorted({int(k[:15],16) for k in pending}):
            db.execute(text("SELECT pg_advisory_xact_lock(:id)"),{"id":2**62+lock})
    existing = dict(db.query(Event.fingerprint,Event.checksum).filter(Event.fingerprint.in_(pending)).all())
    if any(pending[k].checksum!=v for k,v in existing.items()):
        raise HTTPException(409,"Stored event identity has different content")
    db.add_all([row for key,row in pending.items() if key not in existing])
    db.commit()
    accepted = len(pending)-len(existing)
    return dict(accepted=accepted,duplicates=len(order)-accepted,keys=order)


@router.get("")
def search(source:Source|None=None,entity:str=Query("",max_length=200),event_type:str=Query("",max_length=100),
           scope:str=Query("",max_length=250),ip:str=Query("",max_length=45),
           start:datetime|None=None,end:datetime|None=None,before:int|None=None,db:Session=Depends(get_db)):
    q = db.query(Event.id,Event.source,Event.entity,Event.event_type,Event.service,Event.address,
                 Event.observed,Event.received,Event.scope,Event.outcome,Event.fingerprint)
    for col, wanted in [(Event.source,source),(Event.entity,entity.strip().lower()),
                        (Event.event_type,event_type.strip().lower()),(Event.scope,scope.strip())]:
        if wanted:
            if "\x00" in wanted:
                raise HTTPException(422,"Invalid search field")
            q = q.filter(col==wanted)
    if ip:
        if not address(ip):
            raise HTTPException(422,"Invalid address")
        q = q.filter(Event.address==address(ip))
    for bound, lower in [(start,True),(end,False)]:
        if bound:
            if bound.tzinfo is not None:
                bound=bound.astimezone(timezone.utc).replace(tzinfo=None)
            q = q.filter(Event.observed>=bound if lower else Event.observed<bound)
    if before:
        q = q.filter(Event.id<before)
    rows=q.order_by(Event.id.desc()).limit(51).all()
    return dict(rows=[dict(r._mapping) for r in rows[:50]],more=len(rows)>50)


@router.get("/{key}")
def raw(key:str,request:Request,db:Session=Depends(get_db)):
    if request.state.role not in ("admin","analyst","ciso"):
        raise HTTPException(403,"Investigator required")
    row = db.query(Event).filter_by(fingerprint=key).first() if re.fullmatch("[0-9a-f]{64}",key) else None
    if row is None:
        raise HTTPException(404,"Event unavailable")
    return row
