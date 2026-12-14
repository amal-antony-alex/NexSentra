"""Rehearse the image handoff locally. No registry or deployment credentials needed."""
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

inventory=Path("release-inventory.json").resolve()
expected=json.loads(inventory.read_text())["image"]


def check_image():
    actual=subprocess.check_output(["docker","image","inspect","--format","{{.Id}}","nexsentra:local"],text=True).strip()
    if actual!=expected:
        raise RuntimeError("Image differs from staging inventory")


check_image()
with TemporaryDirectory() as temp:
    shutil.copyfile(inventory,Path(temp)/inventory.name)
    subprocess.run(["bash","-ec", """set -o pipefail
docker save nexsentra:local | gzip > image.tar.gz
sha256sum image.tar.gz > image.tar.gz.sha256
sha256sum --check image.tar.gz.sha256
docker load -i image.tar.gz"""],cwd=temp,check=True)
    check_image()
    with (Path(temp)/"image.tar.gz").open("ab") as archive:
        archive.write(b"synthetic corruption")
    result=subprocess.run(["sha256sum","--check","image.tar.gz.sha256"],cwd=temp,capture_output=True)
    if result.returncode!=1 or b"FAILED" not in result.stdout:
        raise RuntimeError("Corrupted archive check failed")
print("Archive round trip matched inventory and altered copy was rejected")
