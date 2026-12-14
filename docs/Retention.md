# Backup and audit retention

Use a protected operator host. Database exports include raw evidence, actor names and response history. Keep the local directory on encrypted storage outside the checkout and limit access. The operator utility is separate from the API and requires Python 3.11 or later. Do not grant the application write access to the archive.

## Export and verification

Run this from the project directory on the Docker host, using the running Compose project name and a new directory on the protected volume.

```sh
python3 scripts/ops/archive.py export /secure/nexsentra/backup-001 --project nexsentra
python3 scripts/ops/archive.py verify /secure/nexsentra/backup-001
```

The exporter uses the original db service. After failover, the database team must select and export the authoritative primary separately. The export excludes browser sessions, password accounts, object ownership and ACLs. Reprovision local accounts after restoring. The upload requires all four S3 Block Public Access settings on the target bucket. Grant the archive operator s3:GetBucketPublicAccessBlock. The utility checks the custom dump catalog for the journal, approvals, workflow records, evidence and feed metadata. It writes a separate SHA-256 manifest. Verification detects changes relative to that manifest. Protect a separate copy of the manifest because anyone able to change both files can replace the local checksum.

Set a backup cadence that meets the approved recovery point objective. Check exit status, verify checksums and alert on missing runs. Record storage and restore evidence outside the application. Preserve a copy of the matching application image and its schema migrations.

## Optional off-host retention

The retain command transfers the entire database export outside the local installation. Use only with explicit authorization for the destination, contents, key and retention period. It applies a compliance retention period to a versioned object. Under [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), this can prevent even administrators from deleting the version before expiry. Keep the encryption key usable for the full retention and recovery period. Apply separate controls for key deletion.

Provision an Object Lock enabled bucket and AWS CLI v2 workload credentials outside NexSentra. Use a restricted role with permission to inspect the lock configuration, create a new encrypted object and read back the exact object's metadata, retention and checksum. Ensure KMS permissions for these operations. Review the [PUT parameters](https://docs.aws.amazon.com/cli/latest/reference/s3api/put-object.html) and [HEAD checksum permissions](https://docs.aws.amazon.com/cli/latest/reference/s3api/head-object.html). The helper supports the commercial AWS partition and single-object uploads up to 5,000,000,000 bytes. Larger databases need a separately verified multipart or managed backup process.

Run `python3 scripts/ops/archive.py retain --help` for the required arguments. Supply an exact bucket name, expected 12-digit owner, KMS key ARN, approved 365–3650 day interval and explicit compliance lock flag. No cloud configuration is bundled. Record the resulting receipt independently. If a write returns an error or metadata verification fails, reconcile the object and its version before any retry. A failed verification does not imply the upload was rolled back.

## Recovery

Fetch the exact version named on the retained receipt into an isolated restore environment. Compare its checksum to the independent receipt and manifest. Restore into an empty database with the matching PostgreSQL major version and `pg_restore --exit-on-error --no-owner --no-acl`. Reapply restricted runtime grants through app.provision with the approved release, invalidate sessions, compare journal and evidence counts and inspect pending jobs before starting workers. Keep live connectors disabled until external receipts have been reconciled. Do not reissue unconfirmed actions blindly.

The automated drill `python3 scripts/quality/archive-check.py` requires the populated nexsentra-lab stack. It performs a real database export and isolated restore, checks the journal trigger, detects deliberate file corruption and uses simulated AWS responses to exercise retention verification. It makes no requests to AWS.
