"""Transport-isolated integration checks on staging PostgreSQL."""
import asyncio
import hashlib
import hmac
import json
import os
import time
from types import SimpleNamespace as Obj
from unittest.mock import patch, Mock
from urllib.parse import urlencode
from fastapi import Request,HTTPException
from app.channels import slack,slack_card,jira
from app.database.database import SessionLocal
from app.operations import Incident,Workflow,Job,Journal

def interaction(action,signature=True):
    payload=dict(type="block_actions",team={"id":"T123"},api_app_id="A123",channel={"id":"C123"},
                 user={"id":"U123"},actions=[action])
    raw=urlencode({"payload":json.dumps(payload)}).encode()
    stamp=str(int(time.time())).encode()
    signed=b"v0="+hmac.new(b"test",b"v0:"+stamp+b":"+raw,hashlib.sha256).hexdigest().encode()
    async def receive():
        return {"type":"http.request","body":raw}
    return Request({"type":"http","headers":[(b"x-slack-request-timestamp",stamp),
        (b"x-slack-signature",signed if signature else b"invalid")]},receive)


with SessionLocal() as db, patch("app.operations.commit",side_effect=lambda session:session.flush()), patch.dict(
        os.environ,SLACK_INTERACTIVE="true",SLACK_SIGNING_SECRET="test",SLACK_APP_ID="A123",SLACK_CHANNEL_ID="C123",
        SLACK_TEAM_ID="T123",SLACK_REVIEWERS='{"U123":"analyst"}',JIRA_SITE="https://example.atlassian.net",
        JIRA_PROJECT="SOC",JIRA_NAMESPACE="lab",JIRA_EMAIL="test@example.org",JIRA_TOKEN="dummy"):
    incident=Incident(title="Messaging test",priority="P1",severity="critical",risk_score=95)
    db.add(incident)
    db.flush()
    flow=Workflow(id=incident.id,stage="pending",owner="SOC",policy=dict(approval="analyst",mode="simulation",
        entity="lab",actions=["quarantine_messages"],targets=[{}],name="Messaging test"))
    db.add(flow)
    db.flush()
    card=slack_card(flow,"SOC")
    approve=card["blocks"][1]["elements"][0]
    for valid,expected in [(False,401),(True,200),(True,409)]:
        try:
            response=asyncio.run(slack(interaction(approve,valid),db))
            assert expected==200 and "responding" in response["text"]
        except HTTPException as exc:
            assert expected==exc.status_code
    assert db.query(Job).filter_by(case_id=flow.id,kind="contain").count()==1
    assert db.query(Journal).filter_by(case_id=flow.id,actor="slack-U123",event="approve").count()==1
    body=dict(case_id=flow.id,stage=flow.stage,owner=flow.owner,policy=flow.policy,classification=None,
              timeline=[dict(at="2026",actor="ir",event="note",detail="restricted evidence")])
    with patch("app.channels.requests.post") as post,patch("app.channels.requests.put") as put:
        lookup=Mock(status_code=200)
        lookup.json.return_value={"issues":[]}
        create=Mock(status_code=201)
        create.json.return_value={"key":"SOC-1"}
        post.side_effect=[lookup,create]
        state,receipt=jira(body,incident,db)
        assert state=="delivered" and receipt.endswith(":SOC-1")
        assert "restricted evidence" not in json.dumps(post.call_args.kwargs["json"])
        db.add(Job(case_id=flow.id,kind="ticket",state=state,receipt=receipt,token="jira-test",body={}))
        db.flush()
        put.return_value.status_code=204
        assert jira(body,incident,db)==(state,receipt)
        assert post.call_count==2 and put.call_args.args[0].endswith("/issue/SOC-1")
print("Slack signature, approval, replay denial and mocked Jira creation and update passed")

from app.worker import deliver
from app.stakeholders import AUDIENCES

for kind, audience in AUDIENCES.items():
    flow=Obj(id=11,owner="restricted owner",stage="pending",policy={"mode":"live","entity":"restricted entity"})
    job=Obj(kind=kind,token="trial",body={"notification_mode":"live"})
    secret="https://lab.environment.api.powerplatform.com/workflows/test?sig=restricted"
    key=kind.upper()+"_WEBHOOK"
    with patch.dict(os.environ,{key:secret,"CONSOLE_URL":"https://console.example.org"}), patch(
            "app.stakeholders.requests.post") as post:
        post.return_value.status_code=202
        state,receipt=deliver(job,flow,None,None)
        assert state=="accepted" and "restricted" not in receipt
        assert post.call_args.args[0]==secret
        sent=post.call_args.kwargs
        assert not sent["allow_redirects"] and sent["headers"]["Idempotency-Key"]=="trial"
        card=sent["json"]["attachments"][0]["content"]
        assert "restricted" not in json.dumps(card) and audience in card["body"][0]["text"]
        assert card["actions"][0]["url"]=="https://console.example.org/#case-11"
        post.return_value.status_code=302
        try:
            deliver(job,flow,None,None)
        except ValueError:
            pass
        else:
            raise AssertionError("Redirect accepted")
        post.reset_mock()
        flow.policy["mode"]="simulation"
        assert deliver(job,flow,None,None)[0]=="simulated"
        flow.policy["mode"]="live"
        os.environ[key]="https://lab.api.powerplatform.com.example.org/"
        try:
            deliver(job,flow,None,None)
        except ValueError:
            pass
        else:
            raise AssertionError("Unexpected webhook host")
        post.assert_not_called()
print("All three Teams audiences, card minimization, simulation and redirect refusal passed")
