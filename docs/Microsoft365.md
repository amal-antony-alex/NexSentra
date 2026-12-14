# Microsoft 365 audit collection

NexSentra can read existing Office 365 Management Activity API subscriptions in the commercial cloud. The separate Graph collector handles Entra sign-ins and Defender alerts. This adapter reads activity records, not message bodies. It never starts or stops a subscription.

## Prerequisites

Use one organization per trust boundary and a dedicated application. Verify the selected subscriptions, audit availability, tenant permissions and data-sharing policy with an authorized administrator. Microsoft's [Activity API reference](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference) describes the ActivityFeed.Read claim, supported subscriptions, pagination and listing-time limits. Verify DLP-specific permissions with the tenant owner before opting into sensitive events. The collector uses [client credentials](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) with the manage.office.com resource.

## Configuration

1. Set M365_TENANT_ID to the lowercase tenant UUID with hyphens. Add a dedicated principal to NEXSENTRA_API_KEYS using the format `m365-<tenant-uuid>:m365_collector:<secret>`. Keep the other entries. Use a distinct random 32-byte secret encoded as hexadecimal. Supply the same secret alone as M365_INGEST_KEY. The key may only submit Microsoft 365 records from that organization.
2. Supply M365_CLIENT_ID and M365_CLIENT_SECRET through protected deployment configuration. Avoid committing credentials or logging rendered Compose configuration. Restrict Docker host access.
3. M365_STREAMS defaults to `Audit.Exchange,Audit.SharePoint`. Other supported selections are Audit.General, Audit.AzureActiveDirectory and DLP.All. Use comma-separated names without spaces. Include only subscribed streams.
4. Build with `sh deploy/build.sh`. Launch with `docker compose -f docker-compose.yml -f deploy/compose/compose.m365.yml up -d --no-build --wait`. Use both files for later operations. The standard deploy/deploy.sh assumes the base layout. Prepare a separate overlay upgrade and rollback rehearsal.
5. Check the collector health and logs. In Events select Microsoft 365 and filter by tenant scope. Compare IDs and counts with a known provider sample. Review routing and raw data access before enabling any related automation.

## Recovery and monitoring

Each stream uses its own file in the m365-progress volume. The first read begins one hour before startup. The collector works in intervals of up to an hour of content availability and trails real time by a minute. Queries overlap by up to two minutes. Record creation time may be earlier. NexSentra deduplicates by organization and record ID.

The offset advances after all pages, content blobs and ordered batch receipts pass validation. An incomplete request can leave some records in the event store. Replays reuse their original IDs. A conflicting record or unsupported source shape halts progress for that stream. Investigate API rejection and compare the original activity schema before resuming. Other streams keep their checkpoints. A revoked credential or repeated throttling can also delay collection.

Health requires a successful checkpoint in the last five minutes for every selected stream and less than 15 minutes of lag. Keep a single writer per volume. The collector stops advancing a checkpoint outside the provider's seven-day listing window. Preserve the volume, identify and document missing intervals, recover the affected records from an independent archive if available, then deliberately provision a fresh checkpoint volume for resumed collection. A new volume only requests the initial hour.

## Local checks

Run `sh scripts/quality/verify.sh` and `sh scripts/quality/graph-config-check.sh`. Synthetic Microsoft responses exercise two pages, 102 records, a partial receipt, an unexpected origin, wrong organization, throttling, a pagination loop and replays into the staging API. The Compose test checks the non-root writer without authenticating externally. These checks leave live tenant consent, real payload coverage, regional endpoints and production throughput unverified.
