"""Operator-only export and optional S3 retention. No cloud request on export."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import uuid


def sha(path):
    digest=hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda:stream.read(1024*1024),b""):
            digest.update(part)
    return base64.b64encode(digest.digest()).decode()


def write_record(path,data):
    with path.open("x") as out:
        json.dump(data,out,indent=2,sort_keys=True)
        out.flush()
        os.fsync(out.fileno())


def export(folder,project):
    folder.mkdir(mode=0o700)
    source=["docker","compose","-p",project,"exec","-T","db"]
    result=subprocess.run(source+["psql","-U","nexsentra","-Atc","select pg_is_in_recovery()"],
                          text=True,capture_output=True,check=True)
    if result.stdout.strip()!="f":
        raise ValueError("Select the authoritative primary for export")
    path=folder/"nexsentra.dump"
    with path.open("xb") as out:
        subprocess.run(source+["pg_dump","-U","nexsentra","--no-owner","--no-acl",
                       "--exclude-table-data=public.login_sessions","--exclude-table-data=public.console_accounts","-Fc","nexsentra"],stdout=out,check=True)
        out.flush()
        os.fsync(out.fileno())
    with path.open("rb") as stream:
        listing=subprocess.run(source+["pg_restore","-l"],stdin=stream,capture_output=True,text=True,check=True).stdout
    for table in ("journal","evidence","approval_decisions","playbook_actions","workflows","reference_editions"):
        if "TABLE DATA public "+table+" " not in listing:
            raise ValueError("Missing table in dump: "+table)
    if any("TABLE DATA public "+table+" " in listing for table in ("login_sessions","console_accounts")):
        raise ValueError("Session exclusion failed")
    manifest=dict(project=project,created=datetime.now(timezone.utc).isoformat(),
                  size=path.stat().st_size,sha256=sha(path),id=uuid.uuid4().hex)
    write_record(folder/"manifest.json",manifest)
    return manifest


def verify(folder):
    info=json.loads((folder/"manifest.json").read_text())
    path=folder/"nexsentra.dump"
    if (not path.is_file() or path.is_symlink() or info["size"]!=path.stat().st_size
            or info["sha256"]!=sha(path) or not re.fullmatch("[0-9a-f]{32}",info["id"])):
        raise ValueError("Backup verification failed")
    return info


def aws(*args):
    result=subprocess.run(["aws","s3api",*args,"--output","json","--no-cli-pager"],
        check=True,stdout=subprocess.PIPE,text=True,env={**os.environ,"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS":"true"})
    return json.loads(result.stdout)


def retain(folder,bucket,owner,kms,days):
    info=verify(folder)
    if (not 365<=days<=3650 or not re.fullmatch("[0-9]{12}",owner)
            or not re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",bucket)
            or not re.fullmatch(r"arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-z0-9-]+",kms)):
        raise ValueError("Check retention period, bucket, expected account and KMS key ARN")
    if not 0<info["size"]<=5000000000:
        raise ValueError("Requires a single PUT archive up to 5 GB")
    args=["--bucket",bucket,"--expected-bucket-owner",owner]
    key="nexsentra/"+info["id"]+".dump"
    receipt=folder/"receipt.json"
    if receipt.exists():
        raise ValueError("This export has a receipt. Inspect its version before uploading again.")
    privacy=aws("get-public-access-block",*args).get("PublicAccessBlockConfiguration",{})
    if not all(privacy.get(flag) is True for flag in (
            "BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")):
        raise ValueError("All bucket public access blocks must be enabled")
    config=aws("get-object-lock-configuration",*args)
    if config["ObjectLockConfiguration"]["ObjectLockEnabled"]!="Enabled":
        raise ValueError("Retention is unavailable")
    until=(datetime.now(timezone.utc)+timedelta(days=days)).replace(microsecond=0)
    response=aws("put-object",*args,"--key",key,"--body",str((folder/"nexsentra.dump").resolve()),
        "--if-none-match","*","--checksum-algorithm","SHA256","--checksum-sha256",info["sha256"],
        "--server-side-encryption","aws:kms","--ssekms-key-id",kms,
        "--object-lock-mode","COMPLIANCE","--object-lock-retain-until-date",until.isoformat())
    version=response.get("VersionId")
    if not version or version=="null":
        raise ValueError("Missing object version. Reconcile the destination manually.")
    remote=aws("head-object",*args,"--key",key,"--version-id",version,"--checksum-mode","ENABLED")
    if (remote.get("VersionId")!=version or remote.get("ObjectLockMode")!="COMPLIANCE"
            or remote.get("SSEKMSKeyId")!=kms or remote.get("ServerSideEncryption")!="aws:kms"
            or remote.get("ChecksumSHA256")!=info["sha256"] or remote.get("ContentLength")!=info["size"]
            or datetime.fromisoformat(remote["ObjectLockRetainUntilDate"].replace("Z","+00:00"))<until):
        raise ValueError("Retention verification failed. Reconcile the destination manually.")
    record=dict(bucket=bucket,owner=owner,key=key,version=version,sha256=info["sha256"],
                retain_until=remote["ObjectLockRetainUntilDate"],kms=kms)
    write_record(receipt,record)
    return record


def main():
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    commands=cli.add_subparsers(dest="operation",required=True)
    for name in ("export","verify","retain"):
        cmd=commands.add_parser(name)
        cmd.add_argument("directory",type=Path)
        if name=="export":
            cmd.add_argument("--project",required=True)
        if name=="retain":
            for arg in ("bucket","owner","kms"):
                cmd.add_argument("--"+arg,required=True)
            cmd.add_argument("--days",type=int,required=True)
            cmd.add_argument("--confirm-compliance-lock",action="store_true",required=True)
    args=cli.parse_args()
    if args.operation=="export":
        info=export(args.directory,args.project)
    elif args.operation=="verify":
        info=verify(args.directory)
    else:
        info=retain(args.directory,args.bucket,args.owner,args.kms,args.days)
    print(json.dumps(info))


if __name__=="__main__":
    main()
