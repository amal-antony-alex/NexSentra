"""Replay synthetic Graph pages into the real staging API without any cloud traffic."""
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import time
import requests
from app import graph
from app.settings import settings

tenant=str(uuid4())
alert=dict(id=str(uuid4()),tenantId=tenant,category="Malware",status="new",severity="high",
           createdDateTime="2026-01-01T00:00:00Z",lastUpdateDateTime="2026-01-01T00:01:00Z",
           evidence=[{"mdeDeviceId":str(uuid4())}])
signin=dict(id=str(uuid4()),userPrincipalName=str(uuid4())+"@example.test",riskLevelDuringSignIn="high",
            createdDateTime="2026-01-01T00:00:00Z",status={"errorCode":0})
keys={role:secret for name,role,secret in settings.api_keys}
nextpage=graph.GRAPH+"security/alerts_v2?$skiptoken=synthetic"
results=[]


def response(body,status=200):
    return SimpleNamespace(status_code=status,json=lambda:body,headers={"Retry-After":"1"})


class Stub:
    mode="interrupt"
    def request(self,method,url,**kw):
        assert kw["allow_redirects"] is False
        if url.startswith(graph.API+"/"):
            assert kw["headers"]["Authorization"]=="Bearer "+keys["automation"]
            res=requests.request(method,url,**kw)
            assert res.status_code==200,res.status_code
            results.append(res.json())
            return res
        if url.startswith("https://login.microsoftonline.com/"):
            assert kw["data"]["grant_type"]=="client_credentials"
            return response({"access_token":"synthetic"})
        assert kw["headers"]["Authorization"]=="Bearer synthetic"
        if url==graph.GRAPH+"auditLogs/signIns":
            return response({"value":[signin]})
        if url==graph.GRAPH+"security/alerts_v2":
            assert "lastUpdateDateTime" in kw["params"]["$filter"]
            link="https://wrong.example.test/ignore" if self.mode=="wrong" else nextpage
            return response({"value":[alert],"@odata.nextLink":link})
        assert url==nextpage
        if self.mode=="interrupt":
            return response({},503)
        return response({"value":[dict(alert,id=str(uuid4()),evidence=[],category="Other")]})


with tempfile.TemporaryDirectory() as folder, patch.object(graph,"STATE",Path(folder)),patch.object(
        graph,"API","http://127.0.0.1:8000/api"),patch.dict(os.environ,GRAPH_CLIENT_ID="app",
        GRAPH_CLIENT_SECRET="test",GRAPH_INGEST_KEY=keys["automation"]),patch("app.graph.time.sleep") as sleep:
    now=int(time.time())
    client=Stub()
    token=graph.authenticate(client,tenant)
    for mode,exc in [("interrupt",graph.Retry),("wrong",ValueError)]:
        client.mode=mode
        try:
            graph.poll(client,tenant,"alerts",token,now)
        except exc:
            pass
        else:
            raise AssertionError("Failed page accepted")
        assert not list(Path(folder).glob("*.json"))
    assert sleep.call_count==2
    client.mode="ok"
    assert graph.poll(client,tenant,"alerts",token,now)==2
    assert results[0]["playbook"]["name"]=="Endpoint compromise"
    assert results[1]["duplicate"] and results[2]["duplicate"]
    assert results[-1]["playbook"]["name"]=="Manual investigation"
    assert graph.poll(Stub(),tenant,"alerts",token,now)==0
    assert graph.poll(client,tenant,"signins",token,now)==1
    assert results[-1]["playbook"]["name"]=="Identity anomaly"
    assert len(list(Path(folder).glob("*.json")))==2
print("Graph OAuth, paging, retry, origin rejection, checkpoint resume and staging ingestion passed")
