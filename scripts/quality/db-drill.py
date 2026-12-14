"""Isolated, planned promotion drill with a pending worker job and confirmed approval."""
import json
import os
import secrets
import subprocess
import time
import uuid
from urllib.request import Request,urlopen

project="nexsentra-promotion-"+secrets.token_hex(4)
env={**os.environ,"NEXSENTRA_PORT":"18083","NEXSENTRA_IMAGE":"nexsentra:local",
     "REPLICATION_PASSWORD":secrets.token_hex(32),"RUNTIME_PASSWORD":secrets.token_hex(32),
     "POSTGRES_PASSWORD":secrets.token_hex(32),"ALLOW_AUTOMATIC_RESPONSE":"false",
     "SLACK_INTERACTIVE":"false","OIDC_REQUIRED":"false"}
for key in ("RESPONSE_TOKEN","TICKET_TOKEN","CONTEXT_TOKEN","JIRA_TOKEN","CONTEXT_URL","TICKET_URL","RESPONSE_URL","JIRA_SITE","VIRUSTOTAL_API_KEY",
            "NEXSENTRA_NOTIFICATION_WEBHOOK_URL","SLACK_SIGNING_SECRET","OIDC_ISSUER","OIDC_ROLE_MAP",
            "OIDC_CLIENT_ID","OIDC_CLIENT_SECRET"):
    env[key]=""
token=secrets.token_hex(32)
env["NEXSENTRA_API_KEYS"]="drill:analyst:"+token

def compose(*args,output=False):
    command=["docker","compose","-p",project,"-f","docker-compose.yml","-f","deploy/compose/compose.postgres.yml",*args]
    return subprocess.run(command,check=True,env=env,text=True,stdout=subprocess.PIPE if output else None,
                          timeout=240).stdout

def sql(service,query):
    return compose("exec","-T",service,"psql","-U","nexsentra","-XAt","-v","ON_ERROR_STOP=1","-c",query,output=True).strip()

def api(path,body=None):
    request=Request("http://127.0.0.1:18083/api"+path,headers={"Authorization":"Bearer "+token,
                     "Content-Type":"application/json"},data=json.dumps(body).encode() if body else None)
    with urlopen(request,timeout=15) as response:
        return json.load(response)

def check():
    compose("up","-d","--no-build","--wait","--wait-timeout","150")
    assert sql("db","show synchronous_commit")=="remote_apply"
    assert sql("db","select sync_state from pg_stat_replication where application_name='nexsentra_standby'")=="sync"
    assert sql("standby","select pg_is_in_recovery()")=="t"
    assert api("/workspace")["mode"]=="simulation"
    compose("stop","-t","5","worker")
    event=dict(event_id=uuid.uuid4().hex,entity="drill",source="lab",event_type="phishing",
               severity="high",timestamp="2026-01-01T00:00:00Z",raw_log="Replication drill")
    result=api("/telemetry",event)
    case=int(result["incident"]["incident_id"])
    path="/cases/"+str(case)
    revision=api(path)["flow"]["revision"]
    assert api(path+"/decisions",dict(action="approve",revision=revision,comment="DR drill"))["stage"]=="responding"
    before=api(path)
    assert len([j for j in before["jobs"] if j["kind"]=="contain" and j["state"]=="queued"])==1
    assert sql("standby",f"select count(*) from journal where case_id={case} and event='approve'")=="1"
    print("Synchronous standby confirmed approval before primary loss",flush=True)
    started=time.monotonic()
    compose("kill","-s","SIGKILL","db")
    assert not compose("ps","-q","--status","running","db",output=True).strip()
    assert sql("standby","select pg_promote(true,30)")=="t"
    assert sql("standby","select pg_is_in_recovery()")=="f"
    for attempt in range(15):
        try:
            after=api(path)
            break
        except OSError:
            if attempt==14:
                raise
            time.sleep(1)
    assert before["flow"]==after["flow"] and before["timeline"]==after["timeline"]
    assert before["evidence"]==after["evidence"]
    assert api("/telemetry",event)["duplicate"]
    print(f"Case reads recovered in {time.monotonic()-started:.1f}s in this drill",flush=True)
    subprocess.run(["docker","start",project+"-worker-1"],check=True,timeout=30)
    for attempt in range(40):
        record=api(path)
        if record["flow"]["stage"]=="isolated":
            break
        time.sleep(.5)
    assert record["flow"]["stage"]=="isolated"
    assert len([e for e in record["timeline"] if e["event"]=="contain.simulated"])==1
    assert not compose("ps","-q","--status","running","db",output=True).strip()
    print("Approval, evidence, duplicate protection and one simulated worker action verified",flush=True)

try:
    check()
finally:
    # The random project and volumes were created solely for this synthetic drill.
    compose("down","--volumes","-t","5")
