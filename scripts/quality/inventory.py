"""Verify runtime Python pins and inventory the release image and UI lockfile."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


image = docker("image","inspect","--format","{{.Id}}","nexsentra:local")
if not re.fullmatch("sha256:[a-f0-9]{64}",image):
    raise SystemExit("Unexpected image identifier")
run = ["run","--rm","--network","none","--read-only","--cap-drop","ALL",image]
installed = json.loads(docker(*run,"python","-m","pip","list","--no-cache-dir","--disable-pip-version-check","--format=json"))
packages = {canonical(item["name"]):item["version"] for item in installed}
expected = {}
for line in Path("backend/constraints.txt").read_text().splitlines():
    name,version = line.split("==")
    if canonical(name) in expected:
        raise SystemExit("Duplicate version constraint")
    expected[canonical(name)] = version
drift = [name for name in (set(packages)|set(expected))-{"pip"} if packages.get(name)!=expected.get(name)]
if drift:
    raise SystemExit("Python dependency drift: "+", ".join(sorted(drift)))
os_rows=docker(*run,"dpkg-query","-W","-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n")
system=[]
for line in os_rows.splitlines():
    status,name,version,arch=line.split("\t")
    if status.startswith("ii"):
        system.append(dict(package=name,version=version,arch=arch))
locked=json.loads(Path("frontend/package-lock.json").read_text())["packages"]
frontend=[]
for path,entry in sorted(locked.items()):
    if not path:
        continue
    if not entry.get("integrity"):
        raise SystemExit("Missing npm integrity pin: "+path)
    frontend.append(dict(path=path,version=entry["version"],integrity=entry["integrity"],
                         dev=entry.get("dev",False),optional=entry.get("optional",False)))
files=["backend/constraints.txt","backend/requirements.txt","frontend/package-lock.json","backend/Dockerfile",
       "docker-compose.yml","deploy/compose/compose.postgres.yml","deploy/compose/compose.monitoring.yml","deploy/compose/compose.replicas.yml"]
base=[l.split()[1] for l in Path("backend/Dockerfile").read_text().splitlines() if l.startswith("FROM ")]
if len(base)!=2 or not all(re.fullmatch(r".+@sha256:[a-f0-9]{64}",ref) for ref in base):
    raise SystemExit("Expected two digest-pinned base images")
runtime_images=sorted({ref for path in ["docker-compose.yml","deploy/compose/compose.postgres.yml","deploy/compose/compose.monitoring.yml","deploy/compose/compose.replicas.yml"]
                       for ref in re.findall(r"(?m)^\s+image:\s*([^\s]+@sha256:[a-f0-9]{64})\s*$",Path(path).read_text())})
if not any(ref.startswith("postgres:16@sha256:") for ref in runtime_images):
    raise SystemExit("Expected a digest-pinned PostgreSQL 16 runtime image")
report=dict(image=image,base=base,python=packages,system=system,npm_lock=frontend,
            runtime_images=runtime_images,
            inputs={p:sha256(Path(p).read_bytes()).hexdigest() for p in files})
Path("release-inventory.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(f"Verified {len(expected)} Python pins, inventoried {len(system)} OS packages and {len(frontend)} npm lock entries")
print(image)
