"""Small, repeatable queue-recovery exercise for the disposable staging stack only."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
import json
from pathlib import Path
import subprocess
import time
from urllib.request import Request,urlopen
from uuid import uuid4

project=["docker","compose","--env-file",".lab.env","-p","nexsentra-lab"]
base="http://127.0.0.1:18081/api"
line=next(line for line in Path(".lab.env").read_text().splitlines() if line.startswith("NEXSENTRA_API_KEYS="))
keys={role:key for name,role,key in (item.split(":") for item in line.split("=",1)[1].split(","))}
batch="drill-"+uuid4().hex
size=100


def call(path,body=None,role="viewer"):
    req=Request(base+path,data=json.dumps(body).encode() if body else None,
        headers={"Authorization":"Bearer "+keys[role],"Content-Type":"application/json"})
    with urlopen(req,timeout=30) as resp:
        return json.load(resp)


def deliver(event):
    start=time.perf_counter()
    result=call("/telemetry",event,"automation")
    return result,time.perf_counter()-start


def counts():
    sql=f"""SELECT count(distinct a.id), count(distinct e.id), count(distinct a.incident_id),
      count(j.id), count(*) FILTER(WHERE j.state='queued'), count(*) FILTER(WHERE j.state='disabled')
      FROM alerts a LEFT JOIN evidence e ON e.id=a.id LEFT JOIN jobs j ON a.incident_id=j.case_id
      WHERE a.source='{batch}'"""
    values=subprocess.check_output(project+["exec","-T","db","psql","-U","nexsentra","-XAt","-c",sql],text=True)
    return tuple(map(int,values.strip().split("|")))


workspace=call("/workspace")
if workspace["mode"]!="simulation" or any(workspace["connectors"].values()):
    raise RuntimeError("Only run against staging with every external integration disabled")
if "18081" not in subprocess.check_output(project+["port","api","8000"],text=True):
    raise RuntimeError("Unexpected staging port")
events=[dict(source=batch,entity=f"{batch}-{i}",event_id=str(i),severity="high",event_type="phishing",
             timestamp=datetime.now(timezone.utc).isoformat(),raw_log="Synthetic report 192.0.2.123") for i in range(size)]
subprocess.run(project+["pause","worker"],check=True)
try:
    begin=time.perf_counter()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(deliver,events+events[:25]))
    intake=time.perf_counter()-begin
    assert len({row["alert_id"] for row,_ in results})==size
    assert sum(bool(row.get("duplicate")) for row,_ in results)==25
    assert counts()==(100,100,100,200,200,0)
finally:
    resumed=time.perf_counter()
    subprocess.run(project+["unpause","worker"],check=True)
for _ in range(90):
    measured=counts()
    if measured[4]==0:
        break
    time.sleep(1)
drain=time.perf_counter()-resumed
assert measured==(100,100,100,200,0,200),measured
latencies=sorted(latency*1000 for _,latency in results)
report={"time_utc":datetime.now(timezone.utc).isoformat(),"parallel_clients":8,"requests":125,"unique_alerts":100,
        "duplicates":25,"persisted_evidence":measured[1],"queued_during_pause":200,"disabled_deliveries":measured[-1],
        "request_rate_per_sec":round(len(results)/intake,2),"p50_ms":round(latencies[62],2),
        "p95_ms":round(latencies[118],2),"queue_drain_seconds":round(drain,2)}
print(json.dumps(report,indent=2))
Path("staging-results.json").write_text(json.dumps(report,indent=2)+"\n")
