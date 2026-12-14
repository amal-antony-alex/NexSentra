"""Run through docker compose exec -T api python - < scripts/quality/contracts.py after smoke."""
import os
from types import SimpleNamespace as Obj
from unittest.mock import patch
from sqlalchemy import text
from app.database.database import engine
from app.worker import deliver

with engine.connect() as db:
    assert db.scalar(text("select current_user"))=="nexsentra_runtime"
    assert not db.scalar(text("select rolsuper from pg_roles where rolname=current_user"))
    for name in ("journal","evidence","failure_matches","signins","reference_entries","reference_editions","case_findings","defender_dispatches"):
        for privilege in ("UPDATE","DELETE","TRUNCATE"):
            assert not db.scalar(text("select has_table_privilege(:table,:priv)"),dict(table=name,priv=privilege))

flow=Obj(id=1,stage="responding",owner="IR",policy={"mode":"live"})
job=Obj(kind="contain",body={"policy":flow.policy,"approved_by":"test"},token="unique")
with patch.dict(os.environ,RESPONSE_URL="https://example.invalid/action",RESPONSE_TOKEN="dummy"), patch("app.worker.requests.post") as post:
    res=post.return_value
    res.status_code=200
    for reply in [{},{"request_id":"different","status":"completed","receipt":"test"},
                  {"request_id":"unique","status":"pending","receipt":"test"}]:
        res.json.return_value=reply
        try:
            deliver(job,flow,None,None)
        except ValueError:
            continue
        raise AssertionError("Unconfirmed action accepted")
    res.json.return_value={"request_id":"unique","status":"completed","receipt":"verified"}
    assert deliver(job,flow,None,None)==("completed","verified")
    assert all(call.kwargs["headers"]["Idempotency-Key"]=="unique" for call in post.call_args_list)
    post.reset_mock()
    flow.policy["mode"]="simulation"
    assert deliver(job,flow,None,None)[0]=="simulated"
    post.assert_not_called()
print("Runtime privileges, mocked provider confirmation and simulation passed")

from app.database.database import SessionLocal
from app.operations import ingest, Telemetry, Workflow, Job, catalog

def simulate(provider, enabled, kind="token_theft", legal=False):
    event=Telemetry(source="contract",entity="user@example.org",event_type=kind,severity="low",
                    raw_log="test",timestamp="2026-01-01T00:00:00Z")
    req=Obj(state=Obj(actor="test"),headers={})
    with SessionLocal() as db, patch("app.enrichment.fetch",return_value=provider), patch(
            "app.operations.commit",side_effect=lambda session:session.flush()), patch.dict(
            os.environ,ALLOW_AUTOMATIC_RESPONSE=enabled, RESPONSE_URL="https://example.invalid"):
        result=ingest(event,req,db,event.model_dump(mode="json",exclude_none=True))
        case=result["incident"]["incident_id"]
        state=db.get(Workflow,case).stage
        assert db.query(Job).filter_by(case_id=case,kind="teams_legal").count()==int(legal)
        assert db.query(Job).filter_by(case_id=case,kind="contain").count()==int(state=="responding")
        return state

trusted=dict(provider="connected",entity="user@example.org",event_type="token_theft",
             criticality="low", privilege="standard", verdict="malicious", geo_anomaly=True,
             mfa=False, automation_authorized=True)
assert simulate(trusted,"true")=="responding"
assert simulate(dict(trusted,breach_suspected=True),"true",legal=True)=="pending"
assert simulate(dict(trusted,breach_suspected=True,entity="unrelated"),"true")=="pending"
assert simulate(trusted,"false")=="pending"
assert simulate(dict(trusted,entity="other"),"true")=="pending"
assert simulate(dict(trusted,privilege="admin"),"true")=="pending"
safe=dict(trusted,verdict="benign",event_type="planned_maintenance")
assert simulate(safe,"false","planned_maintenance")=="investigating"
with patch.dict(catalog,benign=[dict(actor="test",source="contract",entity=trusted["entity"],event_type="planned_maintenance")]):
    assert simulate(safe,"false","planned_maintenance")=="closed"
    assert simulate(dict(safe,verdict="unknown"),"false","planned_maintenance")=="investigating"
print("Opt-in, target binding, privilege and benign exception checks passed")

from contextlib import nullcontext
from datetime import timedelta
from app.worker import deadlines
from app.operations import Incident, Journal, now, retry_delivery, RetryDelivery
from fastapi import HTTPException
with SessionLocal() as db:
    case=Incident(title="Synthetic overdue",priority="P1",severity="critical",risk_score=99,
                  created_at=now()-timedelta(hours=3))
    db.add(case)
    db.flush()
    db.add(Workflow(id=case.id,stage="pending",policy={}))
    db.flush()
    with patch("app.worker.SessionLocal") as sessions:
        sessions.begin.return_value=nullcontext(db)
        for _ in range(2):
            deadlines()
            db.flush()
    assert db.query(Journal).filter_by(case_id=case.id).count()==2
    assert db.query(Job).filter_by(case_id=case.id,kind="notify").count()==2
    delivery=Job(case_id=case.id,kind="ticket",state="failed",attempts=4,token="test-retry",body={})
    db.add(delivery)
    db.flush()
    with patch("app.operations.commit",side_effect=lambda session:session.flush()):
        for role,expected in [("viewer",403),("operator",200),("operator",409)]:
            try:
                retry_delivery(delivery.id,RetryDelivery(reason="contract test"),Obj(state=Obj(role=role,actor="test")),db)
                assert expected==200
            except HTTPException as exc:
                assert exc.status_code==expected
    assert delivery.token=="test-retry" and delivery.state=="queued"
print("Deadline deduplication and operator redelivery checks passed")

from app.reference import active,Edition
with SessionLocal() as db:
    assert active(db,"assets").count()>0
    with patch("app.reference.utc",return_value=now()+timedelta(days=100)):
        assert active(db,"assets").count()==0
print("Feed expiry check passed")

from app.worker import tick
from app.operations import request_response
with SessionLocal() as db:
    case=Incident(title="Dispatch gate test",severity="high",priority="P2",risk_score=70)
    db.add(case)
    db.flush()
    flow=Workflow(id=case.id,stage="responding",policy=dict(approval="analyst",entity="dispatch-test",mode="simulation"))
    db.add(flow)
    db.flush()
    delayed=Job(id=-1,case_id=flow.id,state="queued",kind="contain",token="held-test",
                body=dict(policy=flow.policy,approved_by="test"))
    db.add(delayed)
    db.flush()
    with patch("app.worker.SessionLocal") as sessions, patch("app.worker.deliver") as dispatch, patch(
            "app.operations.lookup",return_value=([dict(criticality="production",privilege="admin")],[])):
        sessions.begin.return_value=nullcontext(db)
        assert tick()
        dispatch.assert_not_called()
        db.flush()
        assert delayed.state=="held" and flow.stage=="pending" and flow.policy["approval"]=="ciso"
        request_response(db,flow,"contain","chief")
        assert delayed.state=="queued" and delayed.token=="held-test" and delayed.body["approved_by"]=="chief"
print("Dispatch gate blocked stale action and preserved request identity")

from app.feedback import quarterly
from app.operations import metrics, Alert, Evidence
from datetime import datetime
from uuid import uuid4
with SessionLocal() as db:
    baseline=datetime(2002,1,2)
    def populate(wrong,human=True):
        incident=Incident(title="Review sample",priority="P1",severity="critical",risk_score=100,created_at=baseline,status="closed")
        db.add(incident)
        db.flush()
        db.add(Workflow(id=incident.id,stage="closed",closed=baseline+timedelta(hours=1),
               classification="false_positive" if wrong else "true_positive",policy=dict(mode="simulation",name="Updated name")))
        alert=Alert(source="test",event_type="test",severity="critical",priority="P1",risk_score=100,
                    raw_log="test",timestamp=baseline-timedelta(minutes=3),created_at=baseline,incident_id=incident.id)
        db.add(alert)
        db.flush()
        db.add(Evidence(id=alert.id,entity="test",payload={},digest="test",fingerprint=uuid4().hex,
                        context=dict(predicted_by="At intake",prediction="true_positive")))
        if human:
            for event,minute in [("pending",10),("approve",13),("close",60)]:
                db.add(Journal(case_id=incident.id,actor="test",event=event,at=baseline+timedelta(minutes=minute)))
        db.flush()
    for i in range(20):
        populate(i<3)
    populate(True,False)
    stats=metrics(db,"2002-01","simulation")
    assert stats["P1_approval_min"]==3 and stats["P1_MTTR_min"]==60 and stats["detection_delay_min"]==3
    assert stats["disagreement"]==[dict(playbook="At intake",samples=20,disagreements=3,percent=15,review_required=False)]
    populate(True)
    flagged=metrics(db,"2002-02","simulation")
    assert flagged["alerts"]==0 and flagged["disagreement"][0]["review_required"]
    assert metrics(db,"2002-04","all")["quarterly_labeled_samples"]==0
    assert metrics(db,"2002-01","live")["quarterly_labeled_samples"]==0
print("Analyst-only drift at 15% and above, quarterly boundaries, approval latency and mode filters passed")
