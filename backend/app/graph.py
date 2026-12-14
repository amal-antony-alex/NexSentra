"""Read-only Microsoft Graph collector. No vendor response permissions required."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit
from uuid import UUID
import requests

STREAMS={"alerts":("security/alerts_v2","lastUpdateDateTime"),"signins":("auditLogs/signIns","createdDateTime")}
GRAPH="https://graph.microsoft.com/v1.0/"
API="http://api:8000/api"
STATE=Path("/state")
log=logging.getLogger("graph")


class Retry(Exception):
    def __init__(self,status,delay=60):
        self.status=status
        self.delay=delay


def send(session,method,url,**kwargs):
    for attempt in range(3):
        response=session.request(method,url,timeout=(5,75),allow_redirects=False,**kwargs)
        if response.status_code==200:
            return response.json()
        delay=response.headers.get("Retry-After","")
        wait=int(delay) if delay.isdigit() else 2**(attempt+1)
        if response.status_code not in (429,500,502,503,504) or attempt==2 or wait>30:
            raise Retry(response.status_code,max(10,wait))
        time.sleep(wait)


def authenticate(session,tenant):
    token=send(session,"POST",f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={"client_id":os.environ["GRAPH_CLIENT_ID"],"client_secret":os.environ["GRAPH_CLIENT_SECRET"],
              "scope":"https://graph.microsoft.com/.default","grant_type":"client_credentials"})["access_token"]
    if not isinstance(token,str) or not token:
        raise ValueError("Invalid access token")
    return token


def normalize(stream,row,tenant):
    if not isinstance(row.get("id"),str) or not row["id"]:
        raise ValueError("Missing Graph ID")
    if stream=="signins":
        entry={k:row[k] for k in ("id","createdDateTime","ipAddress","userPrincipalName","userId",
               "riskLevelDuringSignIn","appId","correlationId","isInteractive","deviceDetail") if row.get(k) is not None}
        entry["userPrincipalName"]=entry.get("userPrincipalName") or entry.get("userId")
        entry["status"]={"errorCode":row["status"]["errorCode"]}
        entry["location"]={"countryOrRegion":(row.get("location") or {}).get("countryOrRegion")}
        geo=(row.get("location") or {}).get("geoCoordinates")
        if isinstance(geo,dict):
            entry["location"]["geoCoordinates"]={k:geo[k] for k in ("latitude","longitude") if geo.get(k) is not None}
        entry["collectorTenant"]=tenant
        return "/integrations/entra/signin",entry
    if row.get("tenantId",tenant).lower()!=tenant:
        raise ValueError("Unexpected tenant")
    evidence=row.get("evidence") or []
    devices={v["mdeDeviceId"] for v in evidence if v.get("mdeDeviceId")}
    identities={v["userAccount"]["userPrincipalName"] for v in evidence
                if (v.get("userAccount") or {}).get("userPrincipalName")}
    mailboxes={v["recipientEmailAddress"] for v in evidence if v.get("recipientEmailAddress")}
    types={str(v.get("@odata.type","")).split(".")[-1] for v in evidence}
    candidates=devices or identities or mailboxes
    event="defender_alert"
    if row.get("status") not in ("resolved","redirected"):
        if "analyzedMessageEvidence" in types and len(mailboxes)==1:
            event,candidates="phishing_detected",mailboxes
        elif row.get("category") in ("Malware","Ransomware") and len(devices)==1:
            event="malware_detected" if row["category"]=="Malware" else "ransomware_detected"
        elif row.get("category")=="CredentialAccess" and len(identities)==1:
            event,candidates="suspicious_login",identities
    stable=hashlib.sha256(json.dumps([tenant,row["id"],row["lastUpdateDateTime"]]).encode()).hexdigest()
    entity=next(iter(candidates)) if len(candidates)==1 else "alert-"+hashlib.sha256(row["id"].encode()).hexdigest()
    attrs={k:row.get(k) for k in ("id","incidentId","lastUpdateDateTime","serviceSource","title",
        "category","status","mitreTechniques","detectorId","alertWebUrl")}
    attrs["tenantId"]=tenant
    return "/telemetry",dict(source="defender_xdr",event_id=stable,entity=entity,event_type=event,
        severity={"high":"high","medium":"medium","low":"low","informational":"low"}.get(row.get("severity"),"medium"),
        timestamp=row["createdDateTime"],attributes=attrs,raw_log=json.dumps(row,sort_keys=True))


def stamp(seconds):
    return datetime.fromtimestamp(seconds,UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def store(path,value):
    tmp=path.with_suffix(".pending")
    with tmp.open("w") as f:
        json.dump(value,f)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


def poll(session,tenant,stream,token,now):
    resource,column=STREAMS[stream]
    path=STATE/f"{tenant}-{stream}.json"
    previous=json.loads(path.read_text())["until"] if path.exists() else now-3600
    until=min(now-60,previous+3600)
    if until<=previous:
        return 0
    start=previous-300
    params={"$filter":f"{column} ge {stamp(start)} and {column} le {stamp(until)}","$top":100}
    url=GRAPH+resource
    pages=set()
    count=0
    while url:
        parsed=urlsplit(url)
        if (parsed.scheme!="https" or parsed.netloc!="graph.microsoft.com" or
            parsed.path!="/v1.0/"+resource or parsed.fragment or url in pages or len(pages)>=10000):
            raise ValueError("Unexpected continuation")
        pages.add(url)
        result=send(session,"GET",url,params=params,headers={"Authorization":"Bearer "+token})
        if not isinstance(result.get("value"),list):
            raise ValueError("Missing page")
        for row in result["value"]:
            route,data=normalize(stream,row,tenant)
            accepted=send(session,"POST",API+route,json=data,headers={
                "Authorization":"Bearer "+os.environ["GRAPH_INGEST_KEY"]})
            if not isinstance(accepted,dict) or not (accepted.get("alert_id") or accepted.get("key") or accepted.get("duplicate")):
                raise ValueError("Missing ingestion acknowledgement")
            count+=1
        url=result.get("@odata.nextLink")
        params=None
    store(path,{"until":until,"received":count})
    return count


def run():
    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    tenant=str(UUID(os.environ["GRAPH_TENANT_ID"]))
    streams=set(os.environ.get("GRAPH_STREAMS","alerts,signins").split(","))
    if not streams or not streams.issubset(STREAMS) or not all(os.environ.get(k) for k in
            ("GRAPH_CLIENT_ID","GRAPH_CLIENT_SECRET","GRAPH_INGEST_KEY")):
        raise ValueError("Incomplete Graph configuration")
    session=requests.Session()
    session.trust_env=False
    due={s:0 for s in streams}
    while True:
        for stream in sorted(streams):
            if due[stream]>time.time():
                continue
            try:
                token=authenticate(session,tenant)
                count=poll(session,tenant,stream,token,int(time.time()))
                (STATE/(stream+".ok")).touch()
                log.info("%s acknowledged %d records",stream,count)
                delay=60
            except Retry as exc:
                log.warning("%s paused after HTTP %d",stream,exc.status)
                delay=max(60,exc.delay)
            except (requests.RequestException,ValueError,KeyError,TypeError,AttributeError,OSError) as exc:
                log.error("%s stopped before checkpoint: %s",stream,type(exc).__name__)
                delay=60
            due[stream]=time.time()+delay
        time.sleep(2)


if __name__=="__main__":
    run()
