"""Use only with the disposable Compose project and no external connectors."""
import json
import os
import time
import uuid
import hmac
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from pathlib import Path

port=os.environ["NEXSENTRA_PORT"]
if (os.getenv("COMPOSE_PROJECT_NAME"),port) not in {("nexsentra-lab","18081"),("nexsentra-lab-drill","18082")}:
    raise SystemExit("Only run through scripts/quality/verify.sh or scripts/quality/failover.sh")
base = "http://127.0.0.1:"+port
keys = next(line.split("=",1)[1] for line in Path(".lab.env").read_text().splitlines() if line.startswith("NEXSENTRA_API_KEYS="))
roles = {role:key for _,role,key in (s.split(":") for s in keys.split(","))}


def api(path, data=None, role="analyst", status=200):
    req=Request(base+"/api"+path, data=json.dumps(data).encode() if data else None,
                headers={"Authorization":"Bearer "+roles.get(role,"missing"),"Content-Type":"application/json"})
    if path=="/integrations/wazuh/webhook":
        secret=next(line.split("=",1)[1] for line in Path(".lab.env").read_text().splitlines() if line.startswith("WAZUH_SIGNING_SECRET="))
        stamp=str(int(time.time()))
        req.add_header("X-NexSentra-Timestamp",stamp)
        req.add_header("X-NexSentra-Signature",hmac.digest(secret.encode(),stamp.encode()+b"."+req.data,"sha256").hex())
    try:
        with urlopen(req,timeout=15) as resp:
            assert resp.status==status, path
            return resp.read() if path.endswith(("report","monitoring")) else json.load(resp)
    except HTTPError as err:
        assert err.code==status,(path,err.code,err.read()[:200])


assert b"NexSentra" in urlopen(base).read()

scope=uuid.uuid4().hex
identity=scope+"@example.org"
at="2026-01-02T12:00:00Z"
provider_records={
    "m365":dict(OrganizationId=scope,Id="365",CreationTime=at[:-1],UserId=identity.upper(),
                Operation="MailItemsAccessed",Workload="Exchange",ClientIP="192.0.2.51:443",ResultStatus="Succeeded"),
    "cloudtrail":dict(recipientAccountId=scope,eventID="aws",eventTime=at,userIdentity={"principalId":identity},
                      eventName="ListBuckets",eventSource="s3.amazonaws.com",sourceIPAddress="192.0.2.51"),
    "gcp":dict(logName=scope,insertId="gcp",timestamp=at,protoPayload={
        "@type":"type.googleapis.com/google.cloud.audit.AuditLog","methodName":"storage.objects.list",
        "serviceName":"storage.googleapis.com","authenticationInfo":{"principalEmail":identity},
        "requestMetadata":{"callerIp":"192.0.2.51"},"status":{"code":0}}),
    "cef":dict(device=scope,id="firewall",timestamp=at,
               line=r"CEF:0|Lab\|Vendor|Gateway|1|filter|Activity|4|act=deny src=192.0.2.51 suser="+identity)
}
event_keys=[]
for provider,record in provider_records.items():
    batch=dict(source=provider,records=[record,record])
    api("/events",batch,"viewer",403)
    api("/events",batch,"analyst",403)
    receipt=api("/events",batch,"automation")
    assert receipt["accepted"]==receipt["duplicates"]==1
    assert api("/events",batch,"automation")["duplicates"]==2
    key=receipt["keys"][0]
    event_keys.append(key)
    api("/events/"+key,role="viewer",status=403)
    api("/events/"+key,role="automation",status=403)
    assert api("/events/"+key)["payload"]==record
mail=provider_records["m365"]
api("/events",dict(source="m365",records=[dict(mail,Id="second"),dict(mail,UserId="other")]),"automation",409)
api("/events",dict(source="m365",records=[dict(mail,Id="third"),{}]),"automation",422)
event_search=api("/events?scope="+scope+"&ip=192.0.2.51",role="viewer")
assert len(event_search["rows"])==4 and all(r["entity"]==identity and "payload" not in r for r in event_search["rows"])
assert api("/events?scope="+scope+"&end="+at)["rows"]==[]
assert len(api("/events?scope="+scope)["rows"])==4
event_query=dict(name="Activity "+scope,reason="Synthetic cross-provider correlation",dataset="events",
                 scope=scope,measure="sources",threshold=4,minutes=5,severity="medium")
event_rule=api("/analytics",event_query,"owner")
event_path="/analytics/"+str(event_rule["id"])
assert api(event_path+"/preview")["rows"][0]["value"]==4
api(event_path+"/reviews",dict(decision="enable",reason="Approved test"),"contributor")

# Test the real aggregate worker, including attachment via independent routing.
feed="scan-"+uuid.uuid4().hex
entities=[feed+"-"+str(i) for i in range(4)]
definition=dict(name=feed,reason="Staging detection change",dataset="alerts",source=feed,
                excluded=[entities[2]],measure="event_types",threshold=2,minutes=5,severity="medium")
api("/analytics",definition,"viewer",403)
api("/analytics",dict(definition,minutes=1),"owner",422)
api("/analytics",dict(definition,measure="sources"),"owner",422)
detector=api("/analytics",definition,"owner")
rid=detector["id"]
scan_path="/analytics/"+str(rid)
for index,entity in enumerate(entities):
    for kind in ["one","two" if index<3 else "one"]:
        event=dict(source=feed,entity=entity,event_type=kind,event_id=uuid.uuid4().hex,
                   severity="low",timestamp="2026-01-03T12:00:00Z",raw_log="Synthetic observation")
        api("/telemetry",event,"automation")
api("/telemetry",dict(event,source="analytics"),"automation",422)
preview=api(scan_path+"/preview")
assert [r["entity"] for r in preview["rows"]]==entities[:2],preview
assert api(scan_path+"/history")=={"scans":[],"matches":[]}
route=api("/rules",dict(source="analytics",event_type="analytic_"+str(rid),template="Identity anomaly",
    team="Identity",reason="Approved staging route"),"owner")
binding="/rules/"+str(route["id"])+"/reviews"
api(binding,dict(decision="attach",reason="Reviewed synthetic test"),"contributor")
enable=dict(decision="enable",reason="Staging verification")
api(scan_path+"/reviews",enable,"owner",403)
api(scan_path+"/reviews",enable,"contributor")
api(scan_path+"/reviews",enable,"contributor",409)
api("/workspace",role="unknown",status=401)
assert api("/workspace")["mode"]=="simulation"
api("/workspace",role="monitor",status=403)
api("/monitoring",role="unknown",status=401)
api("/telemetry",{"source":"test"},"monitor",403)
stats=api("/monitoring",role="monitor")
assert b"nexsentra_workers_ready " in stats and b"nexsentra_queue_delay_seconds " in stats
assert b"actor" not in stats and b"entity" not in stats
for kind in ("phishing_detected","malware_detected","impossible_travel"):
    event=dict(source="lab",event_type=kind,entity=uuid.uuid4().hex,severity="high",
               raw_log="Synthetic event 192.0.2.1",timestamp="2026-01-01T00:00:00Z",
               attributes={"criticality":"production","privilege":"admin","breach_suspected":True} if kind=="malware_detected" else {})
    api("/telemetry",event,"viewer",403)
    result=api("/telemetry",event,"automation")
    assert api("/telemetry",event,"automation")["duplicate"]
    case=result["incident"]["incident_id"]
    path=f"/cases/{case}"
    def change(action,role="analyst",status=200):
        return api(path+"/decisions",dict(action=action,revision=api(path)["flow"]["revision"],
                   comment="Synthetic review",classification="true_positive"),role,status)
    def wait(stage):
        for _ in range(40):
            if api(path)["flow"]["stage"]==stage:
                return
            time.sleep(.5)
        raise AssertionError(stage)
    change("close",status=409)
    if kind=="malware_detected":
        kinds=lambda: sorted(j["kind"] for j in api(path)["jobs"] if j["kind"].startswith("teams_"))
        assert kinds()==["teams_ciso","teams_it"]
        change("flag_breach",role="viewer",status=403)
        change("flag_breach")
        change("flag_breach",status=409)
        assert kinds()==["teams_ciso","teams_it","teams_legal"]
        change("approve",status=403)
    change("approve","ciso")
    change("approve",status=409)
    wait("isolated")
    change("remediate")
    change("recover","ciso")
    wait("recovery_review")
    assert change("close")["stage"]=="closed"
    assert b"simulated" in api(f"/incidents/{case}/report")
    print(kind,"closed")
assert api("/metrics")["closed_cases"]>=3
for _ in range(65):
    results=api(scan_path+"/history")
    if results["scans"]:
        break
    time.sleep(1)
assert len(results["matches"])==results["scans"][0]["matches"]==2,results
assert sorted(r["entity"] for r in results["matches"])==entities[:2]
for detected in results["matches"]:
    case=api("/cases/"+str(detected["case"]))
    assert case["flow"]["stage"]=="pending" and case["flow"]["policy"]["proposal_id"]==route["id"]
    assert len(case["evidence"][0]["payload"]["input_keys"])==2
    assert not any(j["kind"]=="contain" for j in case["jobs"])
api(scan_path+"/reviews",dict(decision="disable",reason="Test complete"),"contributor")
api(binding,dict(decision="detach",reason="Test complete"),"contributor")
api(scan_path+"/reviews",enable,"contributor",409)
event_result=api(event_path+"/history")
assert len(event_result["matches"])==1,event_result
event_case=api("/cases/"+str(event_result["matches"][0]["case"]))
assert event_case["flow"]["stage"]=="investigating"
assert sorted(event_case["evidence"][0]["payload"]["input_keys"])==sorted(event_keys)
api(event_path+"/reviews",dict(decision="disable",reason="Test complete"),"contributor")
print("Four provider formats, batch rollback, deduplication, privacy and cross-source investigation passed")
print("Aggregate preview, distinct event count, exclusions, worker scan, independent routing and deactivation passed")

event={"id":uuid.uuid4().hex,"rule":{"level":10,"groups":["brute_force"]},
       "data":{"srcip":"192.0.2.7"},"agent":{"id":"lab"},"full_log":"Synthetic login"}
first=api("/integrations/wazuh/webhook",event,"automation")
assert api("/integrations/wazuh/webhook",event,"automation")["duplicate"]
case=first["incident"]["incident_id"]
path=f"/cases/{case}"
before=api(path)["flow"]["revision"]
event["id"]=uuid.uuid4().hex
second=api("/integrations/wazuh/webhook",event,"automation")
assert second["incident"]["incident_id"]==case
api(path+"/decisions",dict(revision=before,action="approve",comment="stale"),status=409)
assert change("reject")["stage"]=="escalated"
assert all(j["kind"]!="contain" for j in api(path)["jobs"])
change("review")
change("close")
print("Wazuh correlation, stale revision, rejection passed")

login = dict(id=uuid.uuid4().hex, userPrincipalName=uuid.uuid4().hex+"@example.org",
             createdDateTime="2026-01-01T00:00:00Z", status={"errorCode":0}, riskLevelDuringSignIn="high")
for date in ["2025-11-01","2025-12-31","2026-01-02"]:
    previous=dict(login,id=uuid.uuid4().hex,createdDateTime=date+"T00:00:00Z",
                  riskLevelDuringSignIn="none",location={"countryOrRegion":"IN"})
    api("/integrations/entra/signin",previous,"automation")
signin_alert=api("/integrations/entra/signin",login,"automation")
assert signin_alert["status"]=="awaiting_approval"
snapshot=signin_alert["context"]["investigation"]
assert snapshot["authentication"]==[{"source":"entra","outcome":"successful","count":1}]
assert len(snapshot["signins"])==1 and snapshot["signins"][0]["location"]=="IN"
assert api("/signins/"+snapshot["signins"][0]["key"])["payload"]["createdDateTime"]=="2025-12-31T00:00:00Z"
api("/signins/"+snapshot["signins"][0]["key"],role="viewer",status=403)
api("/behavior",role="viewer",status=403)
hash_value=uuid.uuid4().hex+uuid.uuid4().hex
def observation(entity,kind):
    return api("/telemetry",dict(source="investigation-test",entity=entity,event_id=uuid.uuid4().hex,
        severity="low",event_type=kind,raw_log="File "+hash_value,timestamp="2026-01-01T00:00:00Z"),"automation")
other=observation(uuid.uuid4().hex,"malware_detected")
prior=observation(login["userPrincipalName"],"malware_detected")
snapshot=prior["context"]["investigation"]
assert [r["case"] for r in snapshot["previous"]]==[signin_alert["incident"]["incident_id"]]
assert [(r["case"],r["indicator"]) for r in snapshot["shared"]]==[(other["incident"]["incident_id"],hash_value)]
repeat=observation(login["userPrincipalName"],"malware_detected")
assert repeat["incident"]["incident_id"]==prior["incident"]["incident_id"]
assert all(r["case"]!=prior["incident"]["incident_id"] for r in repeat["context"]["investigation"]["previous"])
stored=api("/cases/"+str(other["incident"]["incident_id"]))["evidence"][0]["context"]["investigation"]
assert not stored["shared"]
print("Historical case links, shared hash, sign-in time boundaries and immutable snapshot passed")
assert api("/integrations/entra/signin",login,"automation")["duplicate"]
principal=uuid.uuid4().hex
for _ in range(5):
    data=dict(eventID=uuid.uuid4().hex,userIdentity={"arn":principal},eventName="ConsoleLogin",
              eventTime="2026-01-01T00:00:00Z", responseElements={"ConsoleLogin":"Failure"})
    key=api("/integrations/cloudtrail/signin",data,"automation")["key"]
assert api("/signins/"+key)["payload"]==data
for _ in range(40):
    grouped=api("/workspace?q="+principal)["cases"]
    if grouped:
        break
    time.sleep(.5)
assert len(grouped)==1
case=api("/cases/"+str(grouped[0]["incident"]["id"]))
assert len(case["evidence"][0]["payload"]["signins"])==5
print("Entra and scheduled CloudTrail detection passed")

source="lab-"+uuid.uuid4().hex
custom=dict(source=source,event_type="vendor_detection",entity=uuid.uuid4().hex,severity="high",
            timestamp="2026-01-02T00:00:00Z",raw_log="custom")
draft=dict(source=source,event_type=custom["event_type"],team="Vendor SOC",
           template="Endpoint compromise",reason="change request")
api("/rules",draft,"analyst",403)
api("/rules",dict(draft,event_type="phishing_detected"),"owner",422)
rule=api("/rules",draft,"owner")
review_path="/rules/"+str(rule["id"])+"/reviews"
decision=dict(decision="attach",reason="reviewed routing")
api(review_path,decision,"owner",403)
api(review_path,decision,"contributor")
api(review_path,decision,"contributor",409)
assert api("/rules")[0]["state"]=="attach"
first=api("/telemetry",custom,"automation")
assert first["playbook"]["proposal_id"]==rule["id"]
assert first["status"]=="awaiting_approval"
api(review_path,dict(decision,decision="detach"),"contributor")
second=api("/telemetry",dict(custom,entity=uuid.uuid4().hex),"automation")
assert second["playbook"]["name"]=="Manual investigation"
path="/cases/"+str(second["incident"]["incident_id"])
manual=dict(action="run",revision=api(path)["flow"]["revision"],comment="Run endpoint review",template=draft["template"])
api(path+"/decisions",manual,"analyst",403)
assert api(path+"/decisions",manual,"operator")["stage"]=="pending"
assert not any(j["kind"]=="contain" for j in api(path)["jobs"])
change("approve","operator",403)
change("reject","analyst")
print("Owner proposal, independent attachment, detachment and manual approval gate passed")

# Unique sources prevent the drill from modifying other test sources.
feed=uuid.uuid4().hex
name=uuid.uuid4().hex
domain="suspect-"+feed+".test"
record=dict(version=1,valid_hours=24,source=feed)
asset=dict(entity=name,owner="SOC",service="finance",criticality="production",privilege="admin")
snapshot=dict(record,assets=[asset])
api("/reference/assets",snapshot,"analyst",403)
edition=api("/reference/assets",snapshot,"admin")
assert api("/reference/assets",snapshot,"admin")["id"]==edition["id"]
api("/reference/assets",dict(record,assets=[]),"admin",409)
api("/reference/assets",dict(record,version=2,assets=[asset,asset]),"admin",422)
misp=dict(record,Event=dict(uuid=str(uuid.uuid4()),published=True,Attribute=[
    dict(type="domain",value=domain,to_ids=True),dict(type="ip-src",value="192.0.2.1",to_ids=False),
    dict(type="url",value="https://example.test",to_ids=True,deleted=True)]))
assert api("/reference/misp",misp,"admin")["count"]==1
notice=dict(source="lab",event_type="phishing",entity=name,severity="low",
            raw_log="Observation "+domain,timestamp="2026-01-01T00:00:00Z",
            attributes=dict(criticality="low",privilege="standard"))
detection=api("/telemetry",notice,"automation")
assert detection["triage"]["priority"]=="P1"
assert detection["context"]["inventory"][0]["edition"]==edition["id"]
assert detection["context"]["feed_hits"][0]["reputation"]=="suspicious"
assert detection["playbook"]["approval"]=="ciso"
path="/cases/"+str(detection["incident"]["incident_id"])
change("approve","analyst",403)
assert api("/reference/hunt?value="+domain)[0]["case"]==detection["incident"]["incident_id"]
assert api("/reference/hunt?value="+name)[0]["entity"]==name
def observe():
    return api("/telemetry",dict(notice,entity=uuid.uuid4().hex),"automation")
assert observe()["triage"]["priority"]=="P2"
watch=dict(record,indicators=[dict(category="domains",value=domain.upper(),reputation="malicious")])
api("/reference/indicators",watch,"admin")
assert observe()["triage"]["priority"]=="P1"
api("/reference/indicators",dict(record,version=2,indicators=[]),"admin")
api("/reference/misp",dict(record,version=2,Event=dict(misp["Event"],Attribute=[])),"admin")
assert observe()["triage"]["priority"]=="P4"
assert api(path)["evidence"][0]["context"]["feed_hits"]
print("CMDB precedence, indicator matching, history search, version checks and withdrawal passed")

new_entity=uuid.uuid4().hex
prior=api("/telemetry",dict(notice,entity=new_entity),"automation")
path="/cases/"+str(prior["incident"]["incident_id"])
assert prior["playbook"]["approval"]=="analyst"
api("/reference/assets",dict(record,version=2,assets=[dict(asset,entity=new_entity)]),"admin")
change("approve","analyst",409)
assert api(path)["flow"]["policy"]["approval"]=="ciso"
change("approve","analyst",403)
assert not any(j["kind"]=="contain" for j in api(path)["jobs"])
change("approve","ciso")
wait("isolated")
print("Inventory change invalidated stale approval and required CISO review")

# Classification feedback is reviewed separately from incident closure.
unhandled=dict(notice,entity=uuid.uuid4().hex,event_type="vendor_"+uuid.uuid4().hex)
missed=api("/telemetry",unhandled,"automation")
case=missed["incident"]["incident_id"]
path=f"/cases/{case}"
change("review")
change("close")
queue=api("/reviews")
assert any(row["case_id"]==case and row["state"]=="open" for row in queue["rows"])
route="/reviews/"+str(case)
draft=dict(latest=0,decision="submit",findings="No matching detection",impact="Delayed investigation",
           gap="Missing vendor mapping",follow_up="Add reviewed mapping",owner="Tier 2",disposition="new_rule")
api(route,draft,"viewer",403)
api(route,draft,"analyst",422)
proposal=api("/rules",dict(source="lab",event_type=unhandled["event_type"],template="Phishing response",
    team="Messaging",reason="missed detection"),"owner")
draft["proposal_id"]=proposal["id"]
finding=api(route,draft,"analyst")
api(route,draft,"analyst",409)
verify=dict(latest=finding["id"],decision="verify",findings="Confirmed playbook linkage")
api(route,verify,"analyst",403)
api(route,verify,"contributor",409)
returned=api(route,dict(verify,decision="return"),"contributor")
api("/rules/"+str(proposal["id"])+"/reviews",dict(decision="attach",reason="Approved in simulation"),"contributor")
revised=api(route,dict(draft,latest=returned["id"]),"analyst")
api(route,dict(verify,latest=revised["id"]),"contributor")
assert any(row["case_id"]==case and len(row["history"])==4 for row in api("/reviews?state=verified")["rows"])
assert api(path)["flow"]["stage"]=="closed"
assert b"review_verify" in api(f"/incidents/{case}/report")
assert api("/metrics?mode=live")["alerts"]==0
assert api("/metrics?month=2000-01")["closed_cases"]==0
api("/metrics?month=not-a-month",status=422)
print("Postmortem, rule linkage, review revisions, independent verification and monthly filters passed")
