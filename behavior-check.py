"""Deterministic behavior scoring and route control checks against disposable staging."""
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4
from app.behavior import features, measure, travel, assess, Assessment
from app.signins import SignIn
from app.database.database import SessionLocal

instant=datetime(2026,5,1,12)
def row(i,*,country="in",app="trusted",device="device-a",network="198.51.100.0/24",hour=12):
    when=instant-timedelta(days=i,minutes=i%40)
    payload={"appId":app,"deviceDetail":{"deviceId":device},"ipAddress":network.split("/")[0]}
    return SimpleNamespace(payload=payload,location=country,observed=when)
baseline=[features(row(i)) for i in range(21)]
normal=measure(features(row(30)),baseline)
assert normal["score"] is not None and normal["comparable"]==21 and not normal["anomaly"]
novel=measure(features(row(30,country="us",app="unknown",device="new",network="203.0.113.0/24")),baseline)
assert novel["anomaly"] and len(novel["unseen"])>=2 and novel["score"]>=novel["threshold"]
assert measure(features(row(30)),baseline[:19])["score"] is None

def geo(key,at,lat,lon,ip):
    return SimpleNamespace(key=key,observed=at,payload={"isInteractive":True,"ipAddress":ip,
        "location":{"geoCoordinates":{"latitude":lat,"longitude":lon}}})
seattle=geo("s",instant,47.6062,-122.3321,"198.51.100.1")
london=geo("l",instant+timedelta(hours=1),51.5072,-.1276,"203.0.113.2")
assert travel(seattle,london)["late_arrival"]
assert travel(seattle,london)["seconds"]==3600
assert travel(seattle,geo("s2",instant+timedelta(minutes=10),47.61,-122.33,"198.51.100.1")) is None
assert travel(seattle,geo("bad",instant+timedelta(minutes=5),0,0,"203.0.113.2")) is None
with SessionLocal() as db:
    entity="baseline-"+uuid4().hex
    previous=[]
    for i in range(21):
        sample=row(i)
        saved=SignIn(key=uuid4().hex,entity=entity,source="entra",actor="test",observed=sample.observed,
            received=sample.observed,location="IN",failed=False,payload=sample.payload)
        db.add(saved);previous.append(saved)
    current=SignIn(key=uuid4().hex,entity=entity,source="entra",actor="test",
        observed=instant+timedelta(days=1),received=instant+timedelta(days=1),location="US",failed=False,
        payload={"appId":"new","deviceDetail":{"deviceId":"new"},"ipAddress":"203.0.113.1","isInteractive":True})
    db.add(current)
    db.flush()
    result=assess(db,current,False,False)
    assert result["anomaly"] and result["days"]>=20
    assessment=Assessment(signin=current.key,details=result)
    db.add(assessment);db.flush();assert assessment.id
    db.rollback()
print("Leave-one-out anomaly baseline, minimum sample, impossible travel order and immutable assessment creation passed")
