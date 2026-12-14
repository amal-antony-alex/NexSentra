"""Synthetic provider responses with real staging HTTP intake. No external requests."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import requests
from app import m365
from app.settings import settings


def reply(data,status=200,headers=None):
    return SimpleNamespace(json=lambda:data,status_code=status,headers=headers or {})


actor,key=next((n,k) for n,role,k in settings.api_keys if role=="m365_collector")
tenant=actor.removeprefix("m365-")
viewer=next(k for _,role,k in settings.api_keys if role=="viewer")
prefix=m365.HOST+"/api/v1.0/"+tenant+"/activity/feed/"
listing=prefix+"subscriptions/content"
second=listing+"?contentType=Audit.Exchange&nextPage=two"
first_blob=prefix+"audit/a$1"
second_blob=prefix+"audit/b$2"
stream="Audit.Exchange"
entity=uuid4().hex+"@example.org"
events=[dict(Id=str(uuid4()),OrganizationId=tenant,UserId=entity,Workload="Exchange",
             Operation="MailItemsAccessed",CreationTime="2026-01-03T01:03:00") for i in range(102)]
records=m365.API+"/events"
auth={"Authorization":"Bearer "+key}
assert requests.get(records,headers=auth,timeout=5).status_code==403
assert requests.post(m365.API+"/telemetry",headers=auth,json={},timeout=5).status_code==403
assert requests.post(records,headers=auth,json=dict(source="cef",records=[{}]),timeout=5).status_code==403
assert requests.post(records,headers=auth,json=dict(source="m365",records=[
    events[0],dict(events[1],OrganizationId=str(uuid4()))]),timeout=5).status_code==403


def count():
    before=None
    ids=set()
    while True:
        result=requests.get(records,params=dict(entity=entity,before=before),timeout=5,
             headers={"Authorization":"Bearer "+viewer}).json()
        ids.update(r["id"] for r in result["rows"])
        if not result["more"]:
            return len(ids)
        before=result["rows"][-1]["id"]


class Provider:
    fault=""
    def request(self,method,url,**kw):
        assert kw["allow_redirects"] is False
        if url==records:
            assert method=="POST" and kw["headers"]==auth
            result=requests.post(records,**kw)
            assert result.status_code==200, result.status_code
            if self.fault=="receipt":
                return reply(dict(accepted=100,duplicates=0,keys=[]))
            return result
        if url==f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token":
            assert method=="POST" and kw["data"]["scope"]=="https://manage.office.com/.default"
            return reply({"access_token":"synthetic"})
        assert kw["headers"]=={"Authorization":"Bearer synthetic"} and method=="GET"
        if url==listing:
            assert kw["params"]["contentType"]==stream
            if self.fault=="throttle":
                return reply([],429,{"Retry-After":"120"})
            target="https://untrusted.example/audit/a" if self.fault=="origin" else first_blob
            return reply([dict(contentId="a",contentType=stream,contentUri=target)],
                headers={"NextPageUri": second})
        if url==first_blob:
            return reply(events[:101])
        if url==second:
            assert kw["params"] is None
            return reply([dict(contentId="b",contentType=stream,contentUri=second_blob)],
                         headers={"NextPageUri":second} if self.fault=="cycle" else {})
        if url==second_blob:
            return reply([dict(events[-1],OrganizationId=str(uuid4()))] if self.fault=="tenant" else events[-1:])
        raise AssertionError("Unexpected destination")


assert count()==0
clock=int(time.time())
stub=Provider()
with TemporaryDirectory() as temp,patch.dict(os.environ,M365_CLIENT_ID="app",M365_CLIENT_SECRET="test",
        M365_INGEST_KEY=key,M365_TENANT_ID=tenant,M365_STREAMS=stream),patch.object(m365,"STATE",Path(temp)):
    state=Path(temp)
    path=state/f"{tenant}-{stream}.json"
    for fault,expected in [("origin",0),("throttle",0),("receipt",100),("tenant",101),("cycle",102)]:
        stub.fault=fault
        try:
            m365.poll(stub,tenant,stream,clock,state)
        except m365.Retry as exc:
            assert fault=="throttle" and exc.delay==120
        except ValueError:
            assert fault!="throttle"
        else:
            raise AssertionError(fault)
        actual=count()
        assert not path.exists() and actual==expected,(fault,actual,expected)
    stub.fault=""
    assert m365.poll(stub,tenant,stream,clock,state)==clock-60
    saved=json.loads(path.read_text())
    assert saved["duplicates"]==102 and saved["blobs"]==2 and count()==102 and m365.healthy()
    stub.fault="throttle"
    try:
        m365.poll(stub,tenant,stream,clock+300,state)
    except m365.Retry:
        pass
    else:
        raise AssertionError("Expected backoff")
    assert json.loads(path.read_text())==saved
    try:
        m365.poll(stub,tenant,stream,clock+8*86400,state)
    except ValueError:
        pass
    else:
        raise AssertionError("Expired window skipped")
print("M365 scoped intake, two pages, 102 events, replay, throttle and checkpoint protection passed")
