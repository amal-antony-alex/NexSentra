"""Optional Jira Cloud and Slack integrations. No outbound activity by default."""
import hashlib
import hmac
import json
import os
import re
import time
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool
import requests

from app.database.database import get_db
from app.operations import Decision, Job, decide

router=APIRouter()


def jira(body,incident,db):
    site=os.environ["JIRA_SITE"].rstrip("/")
    project=os.environ["JIRA_PROJECT"]
    namespace=os.environ["JIRA_NAMESPACE"]
    auth=(os.environ["JIRA_EMAIL"],os.environ["JIRA_TOKEN"])
    if (not re.fullmatch(r"https://[a-z0-9-]+\.atlassian\.net",site)
            or not re.fullmatch("[A-Z][A-Z0-9]{1,30}",project)
            or not re.fullmatch("[a-z0-9-]{3,50}",namespace) or not all(auth)):
        raise ValueError("Invalid Jira configuration")
    label=f"nexsentra-{namespace}-{body['case_id']}"
    base=site+"/rest/api/3"
    options=dict(auth=auth,allow_redirects=False,timeout=(3,10))
    link=os.environ["CONSOLE_URL"].rstrip("/")+f"/#case-{body['case_id']}"
    lines=[f"{incident.priority} | {body['stage']} | {body['owner']}",
           f"{body['policy']['name']} | {body['policy']['mode']} | {body['classification'] or 'unclassified'}",
           "Full case journal: "+link]
    # Keep raw evidence and free-text comments inside NexSentra.
    lines.extend(f"{e['at']} UTC {e['actor']} {e['event']}" for e in body["timeline"][-100:])
    fields={"summary":f"NexSentra #{body['case_id']} {incident.priority} {body['policy']['name']}",
            "description":{"version":1,"type":"doc","content":[
                {"type":"paragraph","content":[{"type":"text","text":line}]} for line in lines]}}
    prefix=f"jira:{site}:{label}:"
    previous=db.query(Job).filter(Job.case_id==body["case_id"],Job.kind=="ticket",Job.state=="delivered",
                                  Job.receipt.startswith(prefix)).order_by(Job.id.desc()).first()
    if previous:
        key=previous.receipt[len(prefix):]
    else:
        found=requests.post(base+"/search/jql",json={"jql":f'project = "{project}" AND labels = "{label}"',
            "fields":["key"],"maxResults":2},**options)
        if found.status_code!=200:
            raise ValueError("Ticket lookup failed")
        issues=found.json()["issues"]
        if not isinstance(issues,list) or len(issues)>1:
            raise ValueError("Ambiguous Jira case")
        key=issues[0]["key"] if issues else None
    if key is None:
        fields.update(project={"key":project},issuetype={"name":os.getenv("JIRA_ISSUE_TYPE") or "Task"},labels=[label])
        created=requests.post(base+"/issue",json={"fields":fields},**options)
        if created.status_code!=201:
            raise ValueError("Jira creation failed")
        key=created.json()["key"]
        if not re.fullmatch(project+"-[0-9]+",key):
            raise ValueError("Invalid Jira response")
    else:
        if not re.fullmatch(project+"-[0-9]+",key):
            raise ValueError("Invalid Jira key")
        updated=requests.put(base+"/issue/"+key,json={"fields":fields},**options)
        if updated.status_code not in (200,204):
            raise ValueError("Jira update failed")
    return "delivered",prefix+key


def slack_card(flow,text):
    card={"text":text}
    if os.getenv("SLACK_INTERACTIVE")!="true" or flow.stage!="pending":
        return card
    summary=(f"Case #{flow.id} | {flow.policy['mode']} | {flow.policy['approval']} approval\n"
             f"{flow.policy['name']} | {flow.policy['entity']}\n"
             +", ".join(flow.policy["actions"])+f"\nReview all {len(flow.policy['targets'])} target sets in the console before deciding.")
    value=f"{flow.id}:{flow.revision}:{int(time.time())}"
    card["blocks"]=[
        {"type":"section","text":{"type":"plain_text","text":text+"\n"+summary}},
        {"type":"actions","elements":[
            {"type":"button","action_id":"nexsentra_"+action,"value":value,
             "text":{"type":"plain_text","text":action.title()},
             "confirm":{"title":{"type":"plain_text","text":action.title()+" case request?"},
                        "text":{"type":"plain_text","text":f"Confirm review of case #{flow.id}, revision {flow.revision}, {flow.policy['mode']} mode."},
                        "confirm":{"type":"plain_text","text":action.title()},
                        "deny":{"type":"plain_text","text":"Cancel"}}}
            for action in ("approve","reject")]}]
    return card


def verify_slack(raw,headers):
    secret=os.getenv("SLACK_SIGNING_SECRET","")
    stamp=headers.get("x-slack-request-timestamp","")
    if not secret or not re.fullmatch("[0-9]{10}",stamp) or abs(time.time()-int(stamp))>300:
        raise HTTPException(401,"Stale or unsigned interaction")
    expected="v0="+hmac.new(secret.encode(),b"v0:"+stamp.encode()+b":"+raw,hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(),headers.get("x-slack-signature","").encode()):
        raise HTTPException(401,"Invalid interaction signature")
    try:
        data=json.loads(parse_qs(raw.decode(),max_num_fields=5)["payload"][0])
        user=data["user"]["id"]
        role=json.loads(os.environ["SLACK_REVIEWERS"]).get(user)
        if (data["type"]!="block_actions" or not re.fullmatch("[A-Z0-9]{3,40}",user)
                or role not in {"analyst","ciso"} or len(data["actions"])!=1
                or not data["team"]["id"] or data["team"]["id"]!=os.environ["SLACK_TEAM_ID"]
                or not data["api_app_id"] or data["api_app_id"]!=os.environ["SLACK_APP_ID"]
                or not data["channel"]["id"] or data["channel"]["id"]!=os.environ["SLACK_CHANNEL_ID"]):
            raise ValueError()
        item=data["actions"][0]
        action={"nexsentra_approve":"approve","nexsentra_reject":"reject"}[item["action_id"]]
        case,revision,issued=map(int,item["value"].split(":"))
        if not 0<=int(time.time())-issued<=900 or not 0<case<2**31:
            raise ValueError()
        return case,Decision(revision=revision,action=action,comment="Confirmed via Slack"),"slack-"+user,role
    except (TypeError,ValueError,KeyError,IndexError,AttributeError):
        raise HTTPException(403,"Invalid or unauthorized review") from None


@router.post("/integrations/slack/actions")
async def slack(request:Request,db=Depends(get_db)):
    if os.getenv("SLACK_INTERACTIVE")!="true" or not os.getenv("SLACK_SIGNING_SECRET"):
        raise HTTPException(404)
    raw=bytearray()
    async for part in request.stream():
        if len(raw)+len(part)>128000:
            raise HTTPException(413)
        raw.extend(part)
    case,decision,actor,role=verify_slack(bytes(raw),request.headers)
    request.state.actor,request.state.role=actor,role
    result=await run_in_threadpool(decide,case,decision,request,db)
    return {"response_type":"ephemeral","replace_original":False,
            "text":f"NexSentra case #{case} is now {result.stage}."}
