"""Poll existing commercial Microsoft 365 audit feeds without changing subscriptions."""
from datetime import UTC, datetime
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
import time
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import requests

from app.graph import API, STATE, Retry, store

HOST = "https://manage.office.com"
TYPES = {"Audit.AzureActiveDirectory","Audit.Exchange","Audit.SharePoint","Audit.General","DLP.All"}
LOG = logging.getLogger("m365")


def streams():
    selected = set(os.getenv("M365_STREAMS", "Audit.Exchange,Audit.SharePoint").split(","))
    if not selected or selected - TYPES:
        raise ValueError("Unsupported audit stream")
    return sorted(selected)


def request(session, method, url, **kwargs):
    response = session.request(method,url,allow_redirects=False,timeout=(5,60),**kwargs)
    if response.status_code != 200:
        delay = response.headers.get("Retry-After", "")
        raise Retry(response.status_code, max(60,int(delay)) if delay.isdigit() else 60)
    return response


def token(session, tenant):
    data = {"client_id":os.environ["M365_CLIENT_ID"],"client_secret":os.environ["M365_CLIENT_SECRET"],
            "scope":HOST+"/.default","grant_type":"client_credentials"}
    value = request(session,"POST",f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
                    data=data).json()["access_token"]
    if not isinstance(value,str) or not value:
        raise ValueError("Empty tenant token")
    return value


def validate_link(url, tenant, stream, listing):
    if not isinstance(url,str) or not url.isascii() or any(ord(c)<=32 for c in url):
        raise ValueError("Invalid link")
    target = urlsplit(url)
    if target.scheme!="https" or target.netloc.lower()!="manage.office.com" or target.fragment:
        raise ValueError("Untrusted origin")
    prefix = rf"/api/v1(?:\.0)?/{tenant}/activity/feed/"
    if listing:
        if not re.fullmatch(prefix+"subscriptions/content",target.path,re.I):
            raise ValueError("Untrusted listing")
        query = parse_qs(target.query,keep_blank_values=True)
        if query.get("contentType") != [stream]:
            raise ValueError("Unexpected content type")
    elif not re.fullmatch(prefix+r"audit/[a-zA-Z0-9_$.,~+!=-]+",target.path,re.I):
        raise ValueError("Untrusted blob path")


def batches(rows, tenant):
    if not isinstance(rows,list):
        raise ValueError("Invalid content")
    pending, size = [], 0
    for row in rows:
        if not isinstance(row,dict) or str(UUID(row["OrganizationId"]))!=tenant:
            raise ValueError("Organization mismatch")
        n = len(json.dumps(row,ensure_ascii=False,allow_nan=False).encode())
        if n>250000:
            raise ValueError("Oversized audit record")
        if len(pending)==100 or n+size>2000000:
            yield pending
            pending, size = [], 0
        pending.append(row)
        size += n
    if pending:
        yield pending


def submit(session, rows):
    response = request(session,"POST",API+"/events",
        headers={"Authorization":"Bearer "+os.environ["M365_INGEST_KEY"]},
        json=dict(source="m365",records=rows)).json()
    expected = [sha256(json.dumps(["m365",r["OrganizationId"].strip(),r["Id"].strip()],sort_keys=True,default=str).encode()).hexdigest()
                for r in rows]
    counts = [response.get("accepted"),response.get("duplicates")]
    if (response.get("keys")!=expected or not all(type(v) is int and v>=0 for v in counts)
            or sum(counts)!=len(rows)):
        raise ValueError("Incomplete or mismatched ingestion receipt")
    return counts


def stamp(value):
    return datetime.fromtimestamp(value,UTC).strftime("%Y-%m-%dT%H:%M:%S")


def poll(session, tenant, stream, now, state=STATE):
    tenant = str(UUID(tenant))
    if stream not in TYPES:
        raise ValueError("Invalid content type")
    path = state/f"{tenant}-{stream}.json"
    previous = json.loads(path.read_text())["until"] if path.exists() else now-3600
    if type(previous) is not int or previous>now or previous<now-7*86400+60:
        raise ValueError("Checkpoint outside feed availability")
    start = max(previous-120, now-7*86400+60)
    until = min(previous+3600, now-60)
    if until<=previous:
        return previous
    headers={"Authorization":"Bearer "+token(session,tenant)}
    url=f"{HOST}/api/v1.0/{tenant}/activity/feed/subscriptions/content"
    params={"contentType":stream,"startTime":stamp(start),"endTime":stamp(until)}
    seen=set()
    accepted=duplicates=blobs=0
    while url:
        if url in seen or len(seen)>=1000:
            raise ValueError("Broken feed pagination")
        seen.add(url)
        response = request(session,"GET",url,headers=headers,params=params)
        page = response.json()
        if not isinstance(page,list):
            raise ValueError("Unexpected listing")
        for entry in page:
            if entry["contentType"]!=stream or not entry.get("contentId"):
                raise ValueError("Unexpected blob metadata")
            link = entry["contentUri"]
            validate_link(link,tenant,stream,False)
            records = request(session,"GET",link,headers=headers).json()
            for part in batches(records,tenant):
                new, repeat = submit(session,part)
                accepted+=new
                duplicates+=repeat
            blobs+=1
        url=response.headers.get("NextPageUri")
        params=None
        if url:
            validate_link(url,tenant,stream,True)
    store(path,dict(until=until,accepted=accepted,duplicates=duplicates,blobs=blobs,checked=now))
    LOG.info("%s through %s UTC, blobs=%d new=%d duplicates=%d",stream,stamp(until),blobs,accepted,duplicates)
    return until


def healthy():
    tenant=str(UUID(os.environ["M365_TENANT_ID"]))
    now=time.time()
    for stream in streams():
        progress=json.loads((STATE/f"{tenant}-{stream}.json").read_text())
        if not 0<=now-progress["checked"]<300 or not 0<=now-progress["until"]<900:
            return False
    return True


def run():
    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    tenant=str(UUID(os.environ["M365_TENANT_ID"]))
    if not all(os.getenv(k) for k in ("M365_CLIENT_ID","M365_CLIENT_SECRET","M365_INGEST_KEY")):
        raise ValueError("Missing collector credentials")
    session=requests.Session()
    session.trust_env=False
    due={stream:0 for stream in streams()}
    while True:
        for stream in due:
            if time.monotonic()<due[stream]:
                continue
            try:
                until=poll(session,tenant,stream,int(time.time()))
                delay=2 if time.time()-until>180 else 60
            except Retry as exc:
                LOG.warning("%s HTTP %d, keeping checkpoint",stream,exc.status)
                delay=exc.delay
            except (ValueError,KeyError,AttributeError,TypeError,requests.RequestException,OSError,OverflowError) as exc:
                LOG.error("%s failed before checkpoint: %s",stream,type(exc).__name__)
                delay=60
            due[stream]=time.monotonic()+delay
        time.sleep(1)


if __name__=="__main__":
    run()
