"""Single-device, CISO-gated Defender for Endpoint integration."""
from datetime import datetime, timedelta, timezone
import os
import re
from uuid import UUID

import requests
from sqlalchemy import Column, DateTime, String, Integer
from sqlalchemy.exc import IntegrityError

from app.database.database import Base, SessionLocal

RESOURCE="https://api.security.microsoft.com"
BASE=RESOURCE+"/api"
LEGACY="https://api.securitycenter.microsoft.com"


class Dispatch(Base):
    # Separate transaction, hence no reference to a locked job or workflow.
    __tablename__="defender_dispatches"
    token=Column(String(64),primary_key=True)
    case_id=Column(Integer,nullable=False)
    device=Column(String(40),nullable=False)
    tenant=Column(String(36),nullable=False)
    operation=Column(String(20),nullable=False)
    reviewer=Column(String(100),nullable=False)
    created=Column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc),nullable=False)


def allowed(tenant,device):
    if os.getenv("MDE_ENABLED")!="true" or not re.fullmatch("[a-f0-9]{40}",device or ""):
        return False
    if not isinstance(tenant,str) or not tenant or tenant!=os.getenv("MDE_TENANT_ID"):
        return False
    try:
        if str(UUID(tenant))!=tenant:
            return False
    except ValueError:
        return False
    return device in {v.strip() for v in os.getenv("MDE_DEVICE_IDS","").split(",")}


def select(actor,source,event,entity,attributes):
    if (not actor or actor!=os.getenv("MDE_COLLECTOR_ACTOR") or source!="defender_xdr"
            or event not in ("malware_detected","ransomware_detected")
            or attributes.get("status") not in ("new","inProgress")
            or not allowed(attributes.get("tenantId"),entity)):
        return None
    return {"provider":"defender","tenant":attributes["tenantId"],"mode":"live","approval":"ciso",
            "name":"Defender endpoint isolation","actions":["isolate_endpoint"]}


def reserve(job,flow):
    try:
        with SessionLocal.begin() as db:
            db.add(Dispatch(token=job.token,case_id=flow.id,tenant=flow.policy["tenant"],
                            device=flow.policy["entity"],operation=job.kind,reviewer=job.body["approved_by"]))
    except IntegrityError:
        return False
    return True


def access_token(tenant):
    resource=os.getenv("MDE_RESOURCE") or RESOURCE
    if resource not in (RESOURCE,LEGACY):
        raise ValueError("Unsupported Defender resource")
    client,secret=os.environ["MDE_CLIENT_ID"],os.environ["MDE_CLIENT_SECRET"]
    if not client or not secret:
        raise ValueError("Missing Defender configuration")
    result=requests.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data=dict(client_id=client,client_secret=secret,scope=resource+"/.default",grant_type="client_credentials"),
        timeout=(3,10),allow_redirects=False)
    if result.status_code!=200 or not result.json().get("access_token"):
        raise ValueError("Defender authentication failed")
    return result.json()["access_token"]


def perform(job,flow,original=None):
    p=flow.policy
    target=p["entity"]
    if (not allowed(p.get("tenant"),target) or p["approval"]!="ciso" or p["mode"]!="live"
            or p["actions"]!=["isolate_endpoint"] or job.body.get("policy")!=p
            or not job.body.get("approved_by") or job.body.get("approved_by")=="automation"
            or not p.get("targets") or any(t.get("entity")!=target for t in p["targets"])):
        return "failed","Defender policy or device authorization changed"
    if job.kind=="recover":
        if (not original or original.state!="completed" or not original.receipt
                or original.body["policy"]["entity"]!=target or original.body["policy"]["tenant"]!=p["tenant"]
                or original.body.get("machine_action")!=original.receipt):
            return "failed","Missing verified isolation receipt"
    operation={"contain":"Isolate","recover":"Unisolate"}[job.kind]
    marker="NexSentra case "+str(flow.id)+" request "+job.token
    action=job.body.get("machine_action")
    auth={"Authorization":"Bearer "+access_token(p["tenant"])}
    if not action:
        if not reserve(job,flow):
            return "failed","Reconcile Defender action before retry: "+marker
        data={"Comment":marker}
        if operation=="Isolate":
            data["IsolationType"]="Full"
        try:
            response=requests.post(f"{BASE}/machines/{target}/{operation.lower()}",json=data,
                headers=auth,allow_redirects=False,timeout=(3,12))
            if response.status_code!=201:
                return "failed","Defender HTTP "+str(response.status_code)+"; reconcile "+marker
            action=str(UUID(response.json()["id"]))
        except (requests.RequestException,TypeError,KeyError,ValueError,AttributeError):
            return "failed","Unconfirmed submission. Reconcile "+marker
        job.body={**job.body,"machine_action":action}
    else:
        action=str(UUID(action))
        response=requests.get(BASE+"/machineactions/"+action,headers=auth,allow_redirects=False,timeout=(3,10))
        if response.status_code!=200:
            raise ValueError("Missing action status")
        result=response.json()
        if (result.get("id")!=action or result.get("type")!=operation or result.get("machineId")!=target
                or result.get("requestorComment")!=marker):
            return "failed","Machine action did not match the approved request"
        if result.get("status")=="Succeeded":
            return "completed",action
        if result.get("status") not in ("Pending","InProgress"):
            return "failed","Defender did not confirm completion: "+action
    if job.attempts>=120:
        return "failed","Polling deadline reached: "+action
    job.due=datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(seconds=30)
    return "queued","Awaiting Defender action "+action
