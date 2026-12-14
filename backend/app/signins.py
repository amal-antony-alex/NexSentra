"""Forwarded identity records. High risk is immediate, failures are grouped by the worker."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import json

from fastapi import HTTPException, Request, Depends
from sqlalchemy import Column, String, DateTime, JSON, Boolean, func, text
from sqlalchemy.orm import Session
from pydantic import ValidationError
from app.database.database import Base, SessionLocal, get_db
from app.operations import router, Telemetry, digest, ingest, now


class SignIn(Base):
    __tablename__ = "signins"
    key = Column(String(64), primary_key=True)
    entity = Column(String(200), nullable=False, index=True)
    source = Column(String(32), nullable=False)
    observed = Column(DateTime, nullable=False, index=True)
    received = Column(DateTime, default=now, index=True)
    location = Column(String(100))
    failed = Column(Boolean, nullable=False)
    payload = Column(JSON, nullable=False)
    actor = Column(String(100), nullable=False)


def parse(source, data):
    if source == "entra":
        return (data["id"], data["userPrincipalName"], data["createdDateTime"], data.get("ipAddress"),
                int(data["status"]["errorCode"]) != 0, data.get("location", {}).get("countryOrRegion"),
                data.get("riskLevelDuringSignIn") == "high",data.get("userId"),data.get("collectorTenant"),
                data.get("riskLevelDuringSignIn"))
    if source == "cloudtrail" and data.get("eventName") == "ConsoleLogin":
        outcome = data["responseElements"]["ConsoleLogin"]
        if outcome in ("Success","Failure"):
            return (data["eventID"], data["userIdentity"]["arn"], data["eventTime"],
                    data.get("sourceIPAddress"), outcome=="Failure", None, False,None,None,None)
    raise ValueError()


@router.post("/integrations/{source}/signin")
def accept(source: str, data: dict, request: Request, db: Session=Depends(get_db)):
    try:
        event_id, entity, timestamp, ip, failed, country, high, user_id, tenant, risk_level = parse(source, data)
        if not isinstance(event_id,str) or not event_id.strip() or not isinstance(entity,str):
            raise ValueError()
        entity = entity.strip().lower()
        raw = json.dumps(data)
        if not entity or "\\u0000" in raw or (country is not None and (not isinstance(country,str) or len(country)>100)):
            raise ValueError()
        event = Telemetry(source=source, entity=entity, timestamp=timestamp, event_id=event_id, source_ip=ip,
                          event_type="suspicious_login", severity="high", raw_log=raw,
                          attributes={"location":country,"userId":user_id,"collectorTenant":tenant,
                                      "riskLevelDuringSignIn":risk_level,"statusCode":0 if not failed else 1})
        if event.timestamp > now()+timedelta(minutes=5):
            raise ValueError()
    except (KeyError, AttributeError, TypeError, ValueError, ValidationError, OverflowError):
        raise HTTPException(422,"Invalid sign-in record")
    actor = request.state.actor
    key = digest([actor,source,event_id])
    if db.bind.dialect.name=="postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k":-1-int(key[:15],16)})
    existing = db.get(SignIn,key)
    if existing:
        if digest(existing.payload)!=digest(data):
            raise HTTPException(409,"Sign-in ID conflict")
        return {"duplicate":True,"key":key}
    history = db.query(SignIn.location).filter(SignIn.entity==entity,SignIn.source==source,
        SignIn.actor==actor,SignIn.failed.is_(False), SignIn.observed<event.timestamp,
        SignIn.observed>=event.timestamp-timedelta(days=30),SignIn.location.isnot(None))
    new_country = bool(country and not failed and history.limit(5).count()>=5 and
                       not history.filter(SignIn.location==country).first())
    current = SignIn(key=key,entity=entity,source=source,observed=event.timestamp,actor=actor,
                     failed=failed,location=country,payload=data)
    db.add(current)
    # The assessment has a foreign key to the immutable sign-in row.
    # Flush the parent before calculating and adding its assessment.
    db.flush()
    from app.behavior import Assessment, assess
    behavior = assess(db,current,high,new_country)
    alert_needed=bool(behavior["reasons"]) and not failed and data.get("isInteractive") is not False
    assessment=Assessment(signin=key,details=behavior)
    if high or new_country or alert_needed:
        # Keep source keys distinct from normalized telemetry and retain the reason.
        event.event_id = "signin-"+key
        request_wrapper = SimpleNamespace(state=request.state,headers={})
        result = ingest(event,request_wrapper,db,{"record":data,"high_risk":high,
            "new_country":new_country,"behavior":behavior})
        if result.get("alert_id"):
            assessment.alert=result["alert_id"]
        db.add(assessment)
        db.commit()
        return {**result,"behavior":behavior}
    db.add(assessment)
    db.commit()
    return {"key":key,"status":"recorded","behavior":behavior}


def scheduled():
    # Sliding five-minute event-time window, including delayed records after restart.
    with SessionLocal() as db:
        sql = text("""
          SELECT s.actor, s.entity, s.source, s.observed, s.key
          FROM (
            SELECT r.*, count(*) OVER (PARTITION BY actor,source,entity ORDER BY observed
                RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW) AS total
            FROM signins r WHERE failed AND received >= :since
            AND NOT EXISTS (SELECT 1 FROM failure_matches m WHERE m.key=r.key)
          ) s WHERE s.total >= 5
          ORDER BY s.received, s.key LIMIT 250
        """)
        pending=db.execute(sql,{"since":now()-timedelta(days=1)}).all()
        for actor,entity,source,observed,key in pending:
            batch = db.query(SignIn).filter(SignIn.failed.is_(True),SignIn.actor==actor, SignIn.entity==entity,
                SignIn.source==source,SignIn.observed.between(observed-timedelta(minutes=5),observed),
                ~SignIn.key.in_(db.query(FailureMatch.key))).order_by(SignIn.observed,SignIn.key).limit(100).all()
            if len(batch)<5:
                continue
            keys=[s.key for s in batch]
            if db.bind.dialect.name=="postgresql":
                if not db.execute(text("SELECT pg_try_advisory_xact_lock(-9000000000000000010)")).scalar():
                    return
                if db.query(FailureMatch).filter(FailureMatch.key.in_(keys)).first():
                    return
            db.add_all(FailureMatch(key=k) for k in keys)
            event=Telemetry(source=source,entity=entity,timestamp=batch[0].observed,severity="high",
                            event_type="brute_force",raw_log=f"{len(batch)} failed sign-ins within five minutes",
                            event_id=digest(keys))
            req=SimpleNamespace(state=SimpleNamespace(actor="scheduler"),headers={})
            ingest(event,req,db,{"signins":keys,"actor":actor,"entity":entity,"rule":"failed_logins_5m_v1"})
            return


class FailureMatch(Base):
    __tablename__="failure_matches"
    key=Column(String(64), primary_key=True)


@router.get("/signins/{key}")
def evidence(key:str,request:Request, db:Session=Depends(get_db)):
    if request.state.role not in ("admin","analyst","ciso"):
        raise HTTPException(403,"Investigator required")
    result=db.get(SignIn,key)
    if result is None:
        raise HTTPException(404,"Unknown sign-in")
    return result
