"""Validate strict STIX 2.1 indicator parsing and snapshot matching in staging."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

from fastapi import HTTPException
from app.reference import StixBatch, stix, stix_indicator, lookup
from app.database.database import SessionLocal

now=datetime.now(timezone.utc)
def indicator(value,pattern,confidence=85,*,start=None,end=None,revoked=False):
    return {"type":"indicator","spec_version":"2.1","id":"indicator--"+str(uuid4()),
        "created":now.isoformat(),"modified":now.isoformat(),"valid_from":(start or now-timedelta(minutes=1)).isoformat(),
        **({"valid_until":end.isoformat()} if end else {}),"pattern_type":"stix","pattern":pattern,
        "confidence":confidence,"labels":["malicious-activity"],"revoked":revoked}

ip=stix_indicator(indicator("ip","[ipv4-addr:value = '198.51.100.9']"),now)
assert ip[0].category=="ips" and ip[0].value=="198.51.100.9" and ip[0].reputation=="malicious"
domain=stix_indicator(indicator("domain","[domain-name:value = 'Bad.Example']",55),now)
assert domain[0].value=="bad.example" and domain[0].reputation=="suspicious"
url=stix_indicator(indicator("url","[url:value = 'https://Example.test/PathA']"),now)
assert url[0].value=="https://Example.test/PathA"
hashed=stix_indicator(indicator("hash","[file:hashes.'SHA-256' = '"+"a"*64+"']"),now)
assert hashed[0].category=="hashes"
assert stix_indicator(indicator("future","[ipv4-addr:value = '198.51.100.10']",start=now+timedelta(hours=1)),now) is None
assert stix_indicator(indicator("expired","[ipv4-addr:value = '198.51.100.11']",end=now-timedelta(seconds=1)),now) is None
assert stix_indicator(indicator("revoked","[ipv4-addr:value = '198.51.100.12']",revoked=True),now) is None
try:
    stix_indicator(indicator("compound","[ipv4-addr:value = '198.51.100.1'] OR [domain-name:value = 'bad.example']"),now)
    raise AssertionError("Compound patterns must be rejected")
except ValueError:
    pass

bundle_id="bundle--"+str(uuid4())
source="stix-check-"+uuid4().hex[:12]
batch=StixBatch(version=1,valid_hours=1,source=source,bundle={"type":"bundle","id":bundle_id,
    "objects":[indicator("stored-ip","[ipv4-addr:value = '198.51.100.42']"),
               indicator("stored-domain","[domain-name:value = 'threat.example']",60)]})
request=SimpleNamespace(state=SimpleNamespace(role="admin",actor="stix-check"))
with SessionLocal() as db:
    saved=stix(batch,request,db)
    assert saved.count==2 and saved.kind=="stix"
    assets,hits=lookup(db,"analyst@example.test",{"ips":["198.51.100.42"],"domains":["threat.example"],"hashes":[],"urls":[]})
    assert not assets and {(h["value"],h["reputation"]) for h in hits}=={
        ("198.51.100.42","malicious"),("threat.example","suspicious")}
    try:
        invalid=StixBatch(version=1,valid_hours=1,source=source+"-invalid",bundle={"type":"bundle",
            "id":"bundle--"+str(uuid4()),"objects":[indicator("bad","[domain-name:value MATCHES '.*']")]})
        stix(invalid,request,db)
        raise AssertionError("Unsupported STIX patterns must be rejected")
    except HTTPException as exc:
        assert exc.status_code==422
print("STIX 2.1 strict patterns, confidence, validity, revocation and snapshot matching passed")
