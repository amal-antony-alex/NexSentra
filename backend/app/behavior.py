"""Explainable per-identity nearest-neighbor scoring and geographic consistency checks."""
from datetime import timedelta
from ipaddress import ip_address, ip_network
from math import asin, ceil, cos, isfinite, radians, sin, sqrt
import json
from statistics import mean
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import Column, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Session

from app.database.database import Base, get_db
from app.models.alert import Alert
from app.signins import SignIn

router = APIRouter(prefix="/behavior")
VERSION = "signin-knn-v1"


class Assessment(Base):
    __tablename__ = "signin_assessments"
    id = Column(Integer, primary_key=True)
    signin = Column(String(64), ForeignKey("signins.key"), unique=True, nullable=False)
    alert = Column(Integer, ForeignKey("alerts.id"), index=True)
    details = Column(JSON, nullable=False)


def coordinates(record):
    if record.get("isInteractive") is not True:
        return None
    location = record.get("location")
    point = location.get("geoCoordinates") if isinstance(location,dict) else None
    if not isinstance(point,dict):
        return None
    lat, lon = point.get("latitude"), point.get("longitude")
    if not all(type(v) in (float,int) and -180<=v<=180 and isfinite(v) for v in (lat,lon)):
        return None
    if abs(lat)>90 or (lat==0 and lon==0):
        return None
    return radians(lat), radians(lon)


def travel(current, other):
    a,b = coordinates(current.payload),coordinates(other.payload)
    if not a or not b:
        return None
    try:
        if ip_address(current.payload.get("ipAddress"))==ip_address(other.payload.get("ipAddress")):
            return None
    except ValueError:
        return None
    hav = sin((a[0]-b[0])/2)**2 + cos(a[0])*cos(b[0])*sin((a[1]-b[1])/2)**2
    km = 12742 * asin(sqrt(min(1,max(0,hav))))
    elapsed = abs((other.observed-current.observed).total_seconds())
    # Apply a one-minute floor when calculating a lower-bound speed.
    speed = km*3600/max(60,elapsed)
    if km<500 or speed<=1000:
        return None
    first,last=sorted([current,other],key=lambda x:(x.observed,x.key))
    return dict(distance_km=round(km),seconds=round(elapsed,2),speed_kmh=round(speed),
                earlier=first.key,later=last.key,late_arrival=first.key==current.key,
                start=first.observed.isoformat(),end=last.observed.isoformat())


def features(row):
    data=row.payload
    device=data.get("deviceDetail")
    values=dict(country=row.location,app=data.get("appId"),
                device=device.get("deviceId") if isinstance(device,dict) else None)
    result={k:v.strip().lower() for k,v in values.items() if isinstance(v,str) and v.strip()}
    try:
        ip=ip_address(data.get("ipAddress") or data.get("sourceIPAddress"))
        result["network"]=str(ip_network((ip,24 if ip.version==4 else 56),strict=False))
    except ValueError:
        pass
    result["utc_hour"]=row.observed.hour+row.observed.minute/60
    return result


def measure(query, baseline):
    # Use the same dimensions for the query and every leave-one-out score.
    keys=[k for k in query if sum(k in item for item in baseline)>=20]
    complete=[item for item in baseline if all(k in item for k in keys)]
    if len(keys)<3 or len(complete)<20:
        return dict(score=None,threshold=None,dimensions=keys,comparable=len(complete),anomaly=False)
    def distance(a,b):
        total=0
        for k in keys:
            if k=="utc_hour":
                gap=abs(a[k]-b[k])
                total+=min(gap,24-gap)/12
            else:
                total+=a[k]!=b[k]
        return 100*total/len(keys)
    def score(sample):
        return round(mean(sorted(distance(sample,x) for x in complete if x is not sample)[:3]),1)
    learned=sorted(score(item) for item in complete)
    threshold=max(65,round(learned[ceil(len(learned)*.95)-1]+10,1))
    value=score(query)
    unusual=[k for k in keys if k!="utc_hour" and not any(query[k]==x[k] for x in complete)]
    return dict(score=value,threshold=threshold,dimensions=keys,unseen=unusual,comparable=len(complete),
                anomaly=value>=threshold and len(unusual)>=2)


def assess(db, current, high, new_country):
    scope = db.query(SignIn).filter(SignIn.actor==current.actor, SignIn.source==current.source,
                                  SignIn.entity==current.entity,SignIn.failed.is_(False))
    prior = scope.filter(SignIn.observed<current.observed,
        SignIn.observed>=current.observed-timedelta(days=30)).order_by(
            SignIn.observed.desc(),SignIn.key).limit(128).all()
    eligible=[row for row in prior if row.payload.get("riskLevelDuringSignIn")!="high"
              and row.payload.get("isInteractive") is not False]
    days=len({row.observed.date() for row in eligible})
    eligible_sample=not current.failed and current.payload.get("isInteractive") is not False
    trained=eligible_sample and days>=5
    result=measure(features(current),[features(row) for row in eligible] if trained else [])
    candidate=None
    if current.source=="entra" and eligible_sample and coordinates(current.payload):
        future=scope.filter(SignIn.observed>=current.observed,
                    SignIn.observed<=current.observed+timedelta(hours=24)).order_by(
                        SignIn.observed,SignIn.key).limit(128).all()
        for side in (prior,future):
            neighbor=next((r for r in side if coordinates(r.payload)),None)
            if neighbor:
                pair=travel(current,neighbor)
                if pair and (not candidate or pair["speed_kmh"]>candidate["speed_kmh"]):
                    candidate=pair
    reasons=[]
    if high:
        reasons.append("provider_high_risk")
    if new_country:
        reasons.append("new_country")
    if candidate:
        reasons.append("impossible_travel")
    if result["anomaly"]:
        reasons.append("behavior_change")
    return dict(version=VERSION,successes=len(eligible),days=days,reasons=reasons,
                travel=candidate,eligible=eligible_sample,**result)


@router.get("")
def list_behavior(request:Request,entity:str=Query("",max_length=200),before:int|None=None,
                  status:Literal["all","flagged","scored"]="all",db:Session=Depends(get_db)):
    if request.state.role not in ("admin","analyst","ciso"):
        from fastapi import HTTPException
        raise HTTPException(403,"Investigator required")
    q=db.query(Assessment,SignIn.entity,SignIn.source,SignIn.observed,Alert.incident_id).join(
        SignIn,SignIn.key==Assessment.signin).outerjoin(Alert,Alert.id==Assessment.alert)
    if entity:
        q=q.filter(SignIn.entity==entity.strip().lower())
    if before:
        q=q.filter(Assessment.id<before)
    if status=="flagged":
        q=q.filter(Assessment.alert.isnot(None))
    elif status=="scored":
        q=q.filter(Assessment.details["score"].as_float().isnot(None))
    rows=q.order_by(Assessment.id.desc()).limit(51).all()
    return dict(more=len(rows)>50,rows=[dict(id=a.id,entity=user,source=source,observed=at,
        case=case,alert=a.alert,signin=a.signin,details=a.details) for a,user,source,at,case in rows[:50]])
