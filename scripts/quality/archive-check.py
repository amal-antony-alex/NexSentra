"""Real staging export and isolated restore. No external storage requests."""
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops"))
import archive

os.umask(0o077)
with TemporaryDirectory() as temp:
    directory=Path(temp)/"trial"
    info=archive.export(directory,"nexsentra-lab")
    assert archive.verify(directory)==info
    path=directory/"nexsentra.dump"
    with path.open("rb") as stream:
        subprocess.run(["sh","scripts/quality/restore-check.sh","--stdin"],stdin=stream,check=True)
    args=[directory,"nexsentra-example","123456789012","arn:aws:kms:us-east-1:123456789012:key/test",366]
    remote=dict(VersionId="v1",ChecksumSHA256=info["sha256"],ContentLength=info["size"],
                ServerSideEncryption="aws:kms",SSEKMSKeyId=args[3],ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate="2099-01-01T00:00:00Z")
    private={"PublicAccessBlockConfiguration":dict(BlockPublicAcls=True,IgnorePublicAcls=True,
        BlockPublicPolicy=True,RestrictPublicBuckets=True)}
    with patch("archive.aws",return_value={"PublicAccessBlockConfiguration":{}}) as request:
        try:
            archive.retain(*args)
        except ValueError:
            assert request.call_count==1 and request.call_args.args[0]=="get-public-access-block"
        else:
            raise AssertionError("Unprotected bucket accepted")
    def trial(overrides):
        with patch("archive.aws",side_effect=[private,{"ObjectLockConfiguration":{"ObjectLockEnabled":"Enabled"}},
                   {"VersionId":"v1"},{**remote,**overrides}]) as request:
            receipt=archive.retain(*args)
            assert "--if-none-match" in request.call_args_list[2].args
            assert receipt["version"]=="v1"
    for invalid in [dict(ObjectLockMode="GOVERNANCE"),dict(ChecksumSHA256="bad"),
                    dict(ObjectLockRetainUntilDate="2000-01-01T00:00:00Z"),dict(VersionId="v2"),
                    dict(SSEKMSKeyId="other")]:
        try:
            trial(invalid)
        except ValueError:
            assert not (directory/"receipt.json").exists()
        else:
            raise AssertionError("Invalid storage receipt accepted")
    trial({})
    with path.open("r+b") as stream:
        stream.write(b"INVALID")
    try:
        archive.verify(directory)
    except ValueError:
        print("Archive restore, tamper rejection and simulated compliance receipt checks passed")
    else:
        raise AssertionError("Modified archive accepted")
