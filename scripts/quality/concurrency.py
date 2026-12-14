"""Concurrent intake and analyst decisions through the staging load balancer."""
import json
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request,urlopen

assert os.environ["COMPOSE_PROJECT_NAME"]=="nexsentra-lab-drill"
base="http://127.0.0.1:18082/api"
keys=next(line.split("=",1)[1] for line in Path(".lab.env").read_text().splitlines() if line.startswith("NEXSENTRA_API_KEYS="))
roles={role:key for _,role,key in (entry.split(":") for entry in keys.split(","))}


def call(path,body=None,role="analyst"):
    req=Request(base+path,data=json.dumps(body).encode() if body else None,headers={
        "Content-Type":"application/json","Authorization":"Bearer "+roles[role]})
    try:
        with urlopen(req,timeout=30) as res:
            return json.load(res)
    except HTTPError as exc:
        if exc.code==409:
            return "conflict"
        raise


event=dict(source="drill",event_type="phishing",entity=uuid.uuid4().hex,event_id=uuid.uuid4().hex,
           timestamp="2026-01-01T00:00:00Z",severity="high",raw_log="Synthetic duplicate test")
assert call("/workspace")["mode"]=="simulation"
with ThreadPoolExecutor(max_workers=8) as pool:
    results=list(pool.map(lambda _:call("/telemetry",event,"automation"),range(16)))
    assert len({row["alert_id"] for row in results})==1
    assert sum(bool(row.get("duplicate")) for row in results)==15
    path="/cases/"+str(results[0]["incident"]["incident_id"])
    revision=call(path)["flow"]["revision"]
    request=dict(action="approve",comment="Simulated concurrent review",revision=revision)
    decisions=list(pool.map(lambda _:call(path+"/decisions",request),range(8)))
    assert decisions.count("conflict")==7
for _ in range(40):
    record=call(path)
    if record["flow"]["stage"]=="isolated":
        break
    time.sleep(.5)
assert record["flow"]["stage"]=="isolated"
assert len([job for job in record["jobs"] if job["kind"]=="contain"])==1
assert len([entry for entry in record["timeline"] if entry["event"]=="contain.simulated"])==1
print("16 simultaneous submissions and 8 approvals produced one alert and one simulated action")
