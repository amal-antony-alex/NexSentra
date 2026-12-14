"""Reviewed, bounded aggregate queries over local alert and identity evidence."""
from datetime import timedelta
from types import SimpleNamespace
from time import monotonic
from contextlib import contextmanager
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, UniqueConstraint, func
from sqlalchemy.orm import Session

from app.database.database import Base, SessionLocal, get_db
from app.models.alert import Alert
from app.models.workflow import Evidence
from app.operations import Telemetry, ingest, digest, now
from app.signins import SignIn
from app.events import Event

router = APIRouter(prefix="/analytics")


class Detector(Base):
    __tablename__ = "detectors"
    id = Column(Integer, primary_key=True)
    owner = Column(String(100), nullable=False)
    spec = Column(JSON, nullable=False)
    created = Column(DateTime, default=now, nullable=False)


class Ruling(Base):
    __tablename__ = "detector_rulings"
    id = Column(Integer, primary_key=True)
    detector = Column(Integer, ForeignKey("detectors.id"), index=True, nullable=False)
    reviewer = Column(String(100), nullable=False)
    decision = Column(String(20), nullable=False)
    reason = Column(String(500), nullable=False)
    created = Column(DateTime, default=now, nullable=False)


class Schedule(Base):
    __tablename__ = "detector_schedules"
    detector = Column(Integer, ForeignKey("detectors.id"), primary_key=True)
    due = Column(DateTime, index=True)
    cursor = Column(String(200))
    matches = Column(Integer, default=0, nullable=False)


class Scan(Base):
    __tablename__ = "detector_scans"
    __table_args__ = (UniqueConstraint("detector", "until"),)
    id = Column(Integer, primary_key=True)
    detector = Column(Integer, ForeignKey("detectors.id"), index=True, nullable=False)
    until = Column(DateTime, nullable=False)
    matches = Column(Integer, nullable=False)
    finished = Column(DateTime, default=now, nullable=False)
    status = Column(String(20), nullable=False)


class Detection(Base):
    __tablename__ = "detector_matches"
    __table_args__ = (UniqueConstraint("detector", "until", "entity"),)
    id = Column(Integer, primary_key=True)
    detector = Column(Integer, ForeignKey("detectors.id"), index=True, nullable=False)
    until = Column(DateTime, nullable=False)
    entity = Column(String(200), nullable=False)
    value = Column(Integer, nullable=False)
    alert = Column(Integer, ForeignKey("alerts.id"), nullable=False)


class Draft(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=3, max_length=100)
    reason: str = Field(min_length=5, max_length=500)
    dataset: Literal["alerts","signins","events"]
    scope: str = Field(default="", max_length=250)
    source: str = Field(default="", pattern=r"^[a-z0-9_.-]{0,100}$")
    event_type: str = Field(default="", pattern=r"^[a-z0-9_.-]{0,100}$")
    outcome: Literal["all","failed","successful"] = "all"
    measure: Literal["records","sources","countries","event_types"]
    minutes: Literal[5,10,15,30,60]
    threshold: int = Field(ge=2, le=100000, strict=True)
    severity: Literal["low","medium","high","critical"]
    excluded: list[str] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def validate_query(self):
        if (self.scope and self.dataset != "events") or "\x00" in self.scope:
            raise ValueError("Invalid event scope")
        if self.dataset=="events" and self.source not in ("","m365","cloudtrail","gcp","cef"):
            raise ValueError("Unknown provider")
        if self.dataset != "signins" and (self.measure == "countries" or self.outcome != "all"):
            raise ValueError("Choose a sign-in dataset")
        if self.dataset == "signins" and (self.measure == "event_types" or self.event_type
                or self.source not in ("", "entra", "cloudtrail")):
            raise ValueError("Unsupported sign-in filter")
        if (self.source and self.measure == "sources") or (self.event_type and self.measure == "event_types"):
            raise ValueError("Cannot count distinct values of a fixed field")
        if self.source == "analytics":
            raise ValueError("Recursive analytics are disabled")
        self.excluded = sorted({v.strip().lower() for v in self.excluded})
        if any(not v or len(v)>200 or "\x00" in v for v in self.excluded) or "\x00" in self.name+self.reason:
            raise ValueError("Invalid field")
        return self


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    decision: Literal["enable","reject","disable"]
    reason: str = Field(min_length=5, max_length=500, pattern=r"^[^\x00]+$")


def inputs(db, spec, until):
    start = until - timedelta(minutes=spec["minutes"])
    if spec["dataset"] == "events":
        entity, received, source = Event.entity, Event.received, Event.source
        observed, key = Event.observed, Event.fingerprint
        distinct = {"event_types": Event.event_type, "sources": source}
        q = db.query(entity)
        if spec["event_type"]:
            q = q.filter(Event.event_type==spec["event_type"])
        if spec.get("scope"):
            q = q.filter(Event.scope==spec["scope"])
    elif spec["dataset"] == "alerts":
        entity, received, source = Evidence.entity, Alert.created_at, Alert.source
        observed, key = Alert.timestamp, Alert.id
        distinct = {"event_types": Alert.event_type, "sources": source}
        q = db.query(entity).select_from(Alert).join(Evidence, Alert.id==Evidence.id).filter(source!="analytics")
        if spec["event_type"]:
            q = q.filter(Alert.event_type==spec["event_type"])
    else:
        entity, received, source = SignIn.entity, SignIn.received, SignIn.source
        observed, key = SignIn.observed, SignIn.key
        distinct = {"countries": func.nullif(func.upper(SignIn.location), ""), "sources": source}
        q = db.query(entity)
        if spec["outcome"] != "all":
            q = q.filter(SignIn.failed.is_(spec["outcome"]=="failed"))
    if spec["source"]:
        q = q.filter(source==spec["source"])
    if spec["excluded"]:
        q = q.filter(~entity.in_(spec["excluded"]))
    q = q.filter(received>=start, received<until, entity.isnot(None))
    metric = func.count(key) if spec["measure"]=="records" else func.count(func.distinct(distinct[spec["measure"]]))
    return q, entity, metric, observed, key


def groups(db, spec, until, cursor=None):
    query, entity, metric, observed, key = inputs(db,spec,until)
    if cursor is not None:
        query = query.filter(entity>cursor)
    return query.add_columns(metric.label("value"),func.min(observed).label("earliest"),
        func.count(key).label("records")).group_by(entity).having(metric>=spec["threshold"]).order_by(entity)


def state(db, rid):
    last = db.query(Ruling).filter_by(detector=rid).order_by(Ruling.id.desc()).first()
    return last.decision if last else "pending"


@router.get("")
def list_detectors(offset:int=Query(0,ge=0), db:Session=Depends(get_db)):
    items = db.query(Detector).order_by(Detector.id.desc()).offset(offset).limit(25).all()
    ids = [row.id for row in items]
    rulings = db.query(Ruling).filter(Ruling.detector.in_(ids)).order_by(Ruling.id).all()
    schedules = {s.detector:s for s in db.query(Schedule).filter(Schedule.detector.in_(ids))}
    return [dict(rule=row, reviews=[v for v in rulings if v.detector==row.id],
                 schedule=schedules.get(row.id), output="analytic_"+str(row.id)) for row in items]


@router.get("/{rid}/history")
def history(rid:int, db:Session=Depends(get_db)):
    scans = db.query(Scan).filter_by(detector=rid).order_by(Scan.id.desc()).limit(20).all()
    matches = db.query(Detection,Alert.incident_id).join(Alert,Alert.id==Detection.alert).filter(
        Detection.detector==rid).order_by(Detection.id.desc()).limit(50).all()
    return dict(scans=scans, matches=[dict(case=case,alert=r.alert,entity=r.entity,value=r.value,
                                           until=r.until) for r,case in matches])


@router.get("/{rid}/preview")
def preview(rid:int, db:Session=Depends(get_db)):
    rule = db.get(Detector,rid)
    if not rule:
        raise HTTPException(404,"Unknown detector")
    end = now()
    rows = groups(db,rule.spec,end).limit(26).all()
    return dict(until=end,more=len(rows)>25,rows=[dict(r._mapping) for r in rows[:25]])


@router.post("")
def propose(data:Draft,request:Request,db:Session=Depends(get_db)):
    if request.state.role!="owner":
        raise HTTPException(403,"Owner required")
    detector = Detector(owner=request.state.actor,spec=data.model_dump())
    db.add(detector)
    db.commit()
    db.refresh(detector)
    return detector


@router.post("/{rid}/reviews")
def review(rid:int,data:Review,request:Request,db:Session=Depends(get_db)):
    if request.state.role!="contributor":
        raise HTTPException(403,"Contributor required")
    rule = db.get(Detector,rid)
    if not rule:
        raise HTTPException(404,"Unknown detector")
    if rule.owner==request.state.actor:
        raise HTTPException(403,"Independent reviewer required")
    if db.bind.dialect.name == "postgresql":
        db.execute(func.pg_advisory_xact_lock(20348,rid))
    if state(db,rid)!=("enable" if data.decision=="disable" else "pending"):
        raise HTTPException(409,"Refresh rule status")
    if data.decision=="enable":
        db.add(Schedule(detector=rid,due=now()))
    elif data.decision=="disable":
        schedule = db.query(Schedule).filter_by(detector=rid).with_for_update().one()
        if schedule.cursor is not None:
            db.add(Scan(detector=rid,until=schedule.due,matches=schedule.matches,status="interrupted"))
        schedule.due = None
    record = Ruling(detector=rid, reviewer=request.state.actor, **data.model_dump())
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


# Delay a failing rule locally so one bad record cannot starve every other schedule.
_deferred = {}


@contextmanager
def claim():
    current = monotonic()
    for rid in list(_deferred):
        if _deferred[rid] <= current:
            del _deferred[rid]
    claimed = None
    try:
        with SessionLocal.begin() as db:
            schedule = db.query(Schedule).filter(Schedule.due<=now()-timedelta(seconds=20),
                ~Schedule.detector.in_(list(_deferred))).order_by(
                Schedule.due,Schedule.detector).with_for_update(skip_locked=True).first()
            if schedule:
                claimed = schedule.detector
            yield db, schedule
    except Exception:
        if claimed is not None:
            _deferred[claimed] = monotonic()+60
        raise


def evaluate():
    # A worker handles one matching entity at a time. The cursor and the resulting
    # alert commit together. Concurrent workers skip a claimed schedule.
    with claim() as (db,schedule):
        if not schedule:
            return False
        rid, until = schedule.detector, schedule.due
        rule = db.get(Detector,rid)
        if state(db,rid) != "enable":
            schedule.due = None
            return True
        spec = rule.spec
        rows = groups(db,spec,until,schedule.cursor).limit(2).all()
        if rows:
            row = rows[0]
            query, entity, _, _, key = inputs(db,spec,until)
            sample = [k for k, in query.filter(entity==row.entity).with_entities(key).order_by(key).limit(100)]
            payload = dict(detector=rid, definition=spec, until=until.isoformat(), records=row.records,
                           value=row.value, input_keys=sample, truncated=row.records>len(sample))
            event = Telemetry(source="analytics",event_type="analytic_"+str(rid),entity=row.entity,
                event_id=digest([rid,until.isoformat(),row.entity]),timestamp=row.earliest,severity=spec["severity"],
                raw_log=f"Scheduled detection {rid} matched {row.value} {spec['measure']}")
            request = SimpleNamespace(state=SimpleNamespace(actor="analytics-worker"),headers={})
            result = ingest(event,request,db,payload,scheduled_detection=True)
            db.add(Detection(detector=rid,until=until,entity=row.entity,value=row.value,alert=result["alert_id"]))
            schedule.cursor = row.entity
            schedule.matches += 1
        if len(rows)<2:
            db.add(Scan(detector=rid,until=until,matches=schedule.matches,status="complete"))
            schedule.due += timedelta(minutes=spec["minutes"])
            schedule.cursor, schedule.matches = None, 0
        return True
