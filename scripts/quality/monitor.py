"""Start optional local Prometheus and verify a fresh authenticated scrape."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import urlopen

parser=argparse.ArgumentParser()
parser.add_argument("--staging",action="store_true")
args=parser.parse_args()
environment=dict(os.environ)
project=[]
port=9090
if args.staging:
    environment.pop("NEXSENTRA_MONITOR_KEY",None)
    project=["--env-file",".lab.env","-p","nexsentra-lab"]
    port=19090
    environment["NEXSENTRA_PORT"]="18081"
environment["MONITOR_PORT"]=str(port)
if not environment.get("NEXSENTRA_MONITOR_KEY"):
    entries=next(line for line in Path(".lab.env" if args.staging else ".env").read_text().splitlines() if line.startswith("NEXSENTRA_API_KEYS="))
    tokens=[entry.split(":",2)[2] for entry in entries.split("=",1)[1].split(",") if ":monitor:" in entry]
    if len(tokens)!=1:
        raise SystemExit("Configure a monitor principal and set NEXSENTRA_MONITOR_KEY")
    environment["NEXSENTRA_MONITOR_KEY"]=tokens[0]
compose=["docker","compose",*project,"-f","docker-compose.yml","-f","deploy/compose/compose.monitoring.yml"]
def run(*command):
    return subprocess.run([*compose,*command],check=True,env=environment,timeout=120)

def read(path):
    with urlopen(f"http://127.0.0.1:{port}/api/v1/"+path,timeout=5) as response:
        return json.load(response)["data"]

started=time.time()
run("up","--no-deps","--no-build","-d","--wait","prometheus")
run("exec","-T","prometheus","promtool","check","config","/etc/prometheus/nexsentra.yml")
run("kill","-s","HUP","prometheus")
started=time.time()
for _ in range(35):
    result=read("query?"+urlencode({"query":'timestamp(up{job="nexsentra"} == 1)'}))["result"]
    workers=read("query?"+urlencode({"query":"nexsentra_workers_ready"}))["result"]
    if result and float(result[0]["value"][1])>=started-1 and workers and float(workers[0]["value"][1])>=1:
        break
    time.sleep(1)
else:
    raise RuntimeError("No fresh successful API scrape with a ready worker")
rules=read("rules")["groups"]
assert any(g["name"]=="nexsentra" and len(g["rules"])==7 and
           any("nexsentra_analytics_delay_seconds" in r["query"] for r in g["rules"]) for g in rules)
assert read("query?"+urlencode({"query":"nexsentra_analytics_delay_seconds"}))["result"]
print(f"Prometheus verified authenticated scrape, worker heartbeat and seven rules on port {port}")
