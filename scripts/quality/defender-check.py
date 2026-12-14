"""No live API calls. Validate approval, receipt polling and crash-safe submission."""
import os
import uuid
from unittest.mock import patch,Mock
from types import SimpleNamespace as Obj
from fastapi import HTTPException
from app import defender
from app.operations import Decision,decide,ingest,Telemetry,Workflow,Job,now
from app.database.database import SessionLocal
from app.worker import deliver
from datetime import timedelta

tenant=str(uuid.uuid4())
device="b"*40
request=Obj(state=Obj(actor="collector",role="automation"),headers={})
event=Telemetry(entity=device,source="defender_xdr",event_type="malware_detected",severity="high",
    event_id=uuid.uuid4().hex,timestamp=now(),raw_log="Synthetic endpoint",
    attributes=dict(tenantId=tenant,status="new"))

def review(role,action):
    req=Obj(state=Obj(actor="test-"+role,role=role))
    return decide(flow.id,Decision(action=action,comment="Test review",revision=flow.revision),req,db)

def confirm(job,action):
    action_id=str(uuid.uuid4())
    post.return_value.status_code=201
    post.return_value.json.return_value={"id":action_id}
    job.attempts=1
    assert deliver(job,flow,None,db)[0]=="queued"
    assert job.body["machine_action"]==action_id
    assert post.call_args.args[0].endswith("/"+device+"/"+action.lower())
    marker=post.call_args.kwargs["json"]["Comment"]
    get.return_value.status_code=200
    result=dict(id=action_id,machineId=device,requestorComment=marker,status="Succeeded",type=action)
    for wrong in [dict(id=str(uuid.uuid4())),dict(type="Other"),dict(machineId="a"*40),
                  dict(requestorComment="wrong"),dict(status="Failed")]:
        get.return_value.json.return_value={**result,**wrong}
        assert deliver(job,flow,None,db)[0]=="failed"
    get.return_value.json.return_value={**result,"status":"Pending"}
    assert deliver(job,flow,None,db)[0]=="queued"
    get.return_value.json.return_value=result
    job.state,job.receipt=deliver(job,flow,None,db)
    assert (job.state,job.receipt)==("completed",action_id)
    db.flush()

with patch.dict(os.environ,MDE_ENABLED="true",MDE_TENANT_ID=tenant,MDE_DEVICE_IDS=device,
                MDE_COLLECTOR_ACTOR="collector"),SessionLocal() as db,patch(
        "app.operations.commit",side_effect=lambda s:s.flush()),patch(
        "app.defender.access_token",return_value="test"),patch("requests.post") as post,patch("requests.get") as get:
    assert not defender.select("unknown",event.source,event.event_type,device,event.attributes)
    assert not defender.select("collector",event.source,event.event_type,"a"*40,event.attributes)
    result=ingest(event,request,db,event.model_dump(mode="json",exclude_none=True))
    flow=db.get(Workflow,result["incident"]["incident_id"])
    assert flow.stage=="pending" and flow.policy["provider"]=="defender"
    try:
        review("analyst","approve")
    except HTTPException as e:
        assert e.status_code==403
        db.refresh(flow)
    else:
        raise AssertionError("CISO gate bypassed")
    review("ciso","approve")
    contain=db.query(Job).filter_by(case_id=flow.id,kind="contain").one()
    with patch.dict(os.environ,MDE_ENABLED="false"):
        assert deliver(contain,flow,None,db)[0]=="failed"
    post.assert_not_called()
    confirm(contain,"Isolate")
    assert post.call_count==1
    saved=contain.body
    contain.body={k:v for k,v in saved.items() if k!="machine_action"}
    assert deliver(contain,flow,None,db)[0]=="failed"
    assert post.call_count==1
    contain.body=saved
    flow.stage="isolated"
    db.flush()
    review("analyst","remediate")
    try:
        review("ciso","recover")
    except HTTPException as e:
        assert e.status_code==409
        db.refresh(flow)
    else:
        raise AssertionError("Monitoring window skipped")
    flow.review_after=now()-timedelta(minutes=1)
    db.flush()
    review("ciso","recover")
    recover=db.query(Job).filter_by(case_id=flow.id,kind="recover").one()
    confirm(recover,"Unisolate")
    assert post.call_count==2
print("Defender CISO gate, allowlist, crash replay denial, isolation and recovery polling passed")
