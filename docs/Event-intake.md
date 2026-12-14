# Event intake and investigation

Use the **Events** page to inspect routine activity separately from incidents. Each provider record retains its original JSON content and a checksum of the application's canonical representation. The normalized columns support searching and aggregate rules. No incident is created by the intake request alone.

## Forwarder contract

Send an authenticated POST to `/api/events` with the source and an array of one to 100 records. Limit each record to 250,000 bytes and the batch to 2,000,000 bytes of serialized record data. Apply request size and concurrency limits at the ingress proxy as well. Use an automation principal assigned to your forwarder. The syslog receiver has a narrower CEF-only credential.

The following example is synthetic. Save it in a test environment and use a lab credential.

```json
{
  "source": "cef",
  "records": [{
    "device": "lab.example.org",
    "id": "test-0001",
    "timestamp": "2026-01-02T12:00:00Z",
    "line": "CEF:0|Example|Gateway|1|fw-deny|Policy decision|4|act=deny src=192.0.2.8 suser=test@example.org"
  }]
}
```

A success response gives accepted and duplicate counts plus one stable key per input record. Treat an identical retry as successful. A conflicting identity returns HTTP 409 and an invalid item returns 422. Both reject the entire transaction. Separate conflicting records before retrying. Use the provider record objects listed below. Strip transport wrappers such as AWS Records or Pub/Sub envelopes at your forwarder.

| Source | Provider object and identity | Mapping |
|---|---|---|
| m365 | [Microsoft 365 audit activity](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema) with OrganizationId and Id | CreationTime, Workload, Operation, UserId or UserKey, optional ClientIP. A timestamp without an offset is interpreted as UTC. |
| cloudtrail | [CloudTrail event](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) with recipientAccountId or userIdentity.accountId and eventID | eventTime, eventSource, eventName and the first available ARN, principal ID or invoking service. Console login forwarding for the existing sign-in detector remains separate. |
| gcp | [Cloud Audit Log entry](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) with logName, insertId and timestamp | Requires an AuditLog protoPayload with serviceName and methodName. Uses principalEmail, principalSubject or resourceName in order. |
| cef | Device ID, stable record ID, timestamp and a [CEF](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping) line | Uses signature ID, vendor, product, action, source IP and the first available source user, source host, source IP or destination host. |

Supported identifiers have limits. The normalized entity is lowercase and up to 200 characters. Event types use lowercase letters, numbers, underscores, dots and hyphens up to 100 characters. Intake rejects unsupported shapes. An unknown outcome indicates insufficient mapping information. Keep a durable upstream copy of rejected records.

## Investigation

1. Filter by provider, entity, operation, source address, scope or observation time. The start is inclusive and the end is exclusive. Results appear in descending receipt ID order.
2. Open a row to see its service and account or log scope. Analysts, CISOs and admins can inspect original JSON. Other human roles can see normalized metadata, which may itself be sensitive.
3. In Analytics select **Provider events**. Specify the exact account, device or log scope when needed. A blank scope pools the installation's sources. Use a single trust boundary per installation and check identity naming before correlating across providers.
4. Preview, approve and inspect a matching case. The investigation panel exposes up to 100 original event references per generated alert. Review automation bindings separately. A shared identifier is not proof of a shared identity.

## Optional CEF receiver

The Docker overlay accepts [octet-counted TLS syslog](https://www.rfc-editor.org/rfc/rfc5425) with a [version 1 syslog header](https://www.rfc-editor.org/rfc/rfc5424) and a UTF-8 CEF message. It does not implement UDP or newline framing. Each frame is at most 65,536 bytes and requires an offset-aware timestamp. The client certificate must have exactly one distinct DNS subject alternative name and match the explicit allowlist. The certificate name determines device scope. Identical frame bytes from the same device collapse into one record. Include unique message IDs or precise timestamps for repeated identical events.

- Provide a private certificate directory outside the repository. Place the server certificate chain in server.crt, the server private key in server.key and the trusted client CA bundle in clients.crt. Allow the container user 10001 to read the files. Use a dedicated CA, restrict host access, rotate keys and recreate the listener on certificate changes.
- Add a unique name:cef_collector:secret entry to NEXSENTRA_API_KEYS. Set CEF_COLLECTOR_KEY to that secret. This principal can only post CEF batches. Set CEF_CLIENT_NAMES to comma-separated DNS names and CEF_CERT_DIR to the absolute directory path on the Docker host.
- Run `docker compose -f docker-compose.yml -f deploy/compose/compose.syslog.yml up -d --no-build --wait` with the current image. Use both files for subsequent operations. Port 6514 binds to loopback unless CEF_LISTEN_IP specifies a private collector interface. Restrict traffic to approved relays.
- Verify one synthetic record in Events before connecting real data. Check the syslog container health and logs. A queue older than two minutes or any quarantined row fails health checks. HTTP 409, 413 and 422 stay in the spool for investigation. Other unsuccessful responses retry while the record stays on disk.
- Preserve the syslog-spool volume. It holds sensitive payloads in SQLite, including quarantined rows. Limit access, encrypt the backing disk and monitor capacity. At 10,000 queued or quarantined records the listener closes incoming connections. TLS transport has no application-level persistence acknowledgement. Keep durable upstream buffering and reconcile source counts after interruptions. This single-listener configuration has no automatic receiver failover.

## Acceptance

Run `sh scripts/quality/verify.sh` with the staging stack only. It checks batch rollback, four source mappings, a cross-source detector, restricted raw reads, temporary client certificates, replay, local queue restart, simulated HTTP outage and quarantine. The TLS test runs on loopback inside the staging container. Verify the deployed certificate mounts, host network, forwarding service, rate limits and real vendor schemas separately.
