# NexSentra

Next-generation security operations and centralized threat response.

NexSentra packages a React console and FastAPI service in one image. Compose starts a digest-pinned PostgreSQL 16 image, applies Alembic migrations, then launches the API and a separate database-backed worker. On Linux the console is available at http://localhost:8080. The Windows WSL launcher prints a URL on WSL’s private interface. Data stays in the Compose project volume. The existing SQLite file is separate.

See the [project report](docs/Project-Report.md), [local acceptance results](docs/Acceptance.md), [security review](docs/Security-Review.md), [manual response guide](docs/Manual-response.pdf) and [delivery workflow](.github/workflows/delivery.yml). External actions default to simulation. Use a separate installation per organization.

## Repository layout

- `backend/` — API, data models and database migrations.
- `frontend/` — React console.
- `configs/` — Prometheus rules and proxy configuration.
- `deploy/` — local and release launchers, Compose overlays and PostgreSQL setup scripts.
- `scripts/quality/` — validation, staging and recovery drills.
- `scripts/ops/` — credential bootstrap, account management and archive operations.
- `docs/` — operator and project documentation.
- `docker-compose.yml` — default local stack.

## Start

On Windows, open PowerShell in this checkout and run `./deploy/deploy-local.ps1`. It creates a private `.env` if needed, builds `nexsentra:local`, starts the Compose stack, waits for healthy services and prints the URL to open. Ubuntu WSL must be installed with Docker available. The URL uses WSL's private interface and can change after a restart. To only rebuild the image, run `./deploy/build.ps1`. Keep `.env` private; Git ignores it. To stop the local stack, run `wsl.exe -d Ubuntu -- docker compose down` from this checkout. This preserves the database volume.

From the checkout in Ubuntu, WSL or another Docker host with Python 3 and GNU tar, generate credentials once and launch the stack.

```sh
python3 scripts/ops/bootstrap.py
sh deploy/build.sh
docker compose up -d --no-build --wait
```

The generator refuses to overwrite .env. If credentials already exist, skip generation. For a fresh installation, run `python3 scripts/ops/console-account.py admin admin` and `python3 scripts/ops/console-account.py analyst1 analyst` from the Docker host. Each command prompts for a password and creates a new account. Repeat with a unique username for each analyst. Existing accounts persist in PostgreSQL. Use the exact address printed by the launcher for password sign-in. If you deploy with HTTPS, set CONSOLE_URL to the public HTTPS origin.

Administrators land on Administration and can enable or disable analyst access, end sessions, inspect connectors and manage failed deliveries. Analysts land on Incidents. Password sessions use an HttpOnly cookie and expire after 15 minutes. Required SSO disables password sign-in. For API key access, select Use API key and enter only the secret portion of your principal in .env. Key mode uses tab session storage. Keep the WSL distribution running while using the app. To stop, run `docker compose down`. Keep the volume for subsequent runs.

For a demonstration, open the URL printed by `deploy/start.ps1` on Windows, or `http://localhost:8080` from Ubuntu. Choose Ingest event and submit the synthetic phishing example. Open the evidence, record a rationale and approve or reject. Refresh after dispatch. Remediate, recover, review findings, classify and close. Download the report from the case. Simulation skips the monitoring wait and records simulated dispatches. No provider changes occur by default. The isolated stage in simulation denotes a simulated result. Existing SQLite cases without workflow records are read-only.

## Access and evidence

The key setting accepts comma-separated name:role:secret entries. Use distinct random secrets. Automation keys only post telemetry. Monitor keys only read service metrics. Viewers have read access. Owners propose custom rules and contributors attach, reject or detach them. Analysts and admins investigate and decide. CISO authorization is required for production admin containment and recovery. Operators may retry failed response jobs or request a manual playbook for a single unhandled alert. The approved template library and built-in event bindings live in backend/app/policies.json. Require independent review of policy changes and protection of the main branch and release tags in the Git host. Git permissions and environment approvals require repository administration.

The journal and evidence have PostgreSQL triggers rejecting updates, deletes and truncation. A database administrator can remove triggers. Use a separate protected archive for retention. The stack has no automatic deletion. Limit access to raw evidence. Compose uses the owner for migrations and nexsentra_runtime for the API and worker. An older .env needs a new RUNTIME_PASSWORD with 64 random lowercase hex characters. Place TLS termination and identity controls in front of remote access. The trusted TLS proxy must set HSTS for the public console domain and enforce its own request limits; the app does not trust forwarded-protocol headers or emit HSTS on its local HTTP endpoint.

## Rule governance

Use the Playbooks page to propose a lowercase source and event type, a reviewed template, a team and a change reference. A different contributor must approve before the rule becomes active. Attachments cannot override built-in events. Only one attachment is active per pair. Detach before replacing it. Changing the catalog version or template expires the binding. Re-propose against the new version. PostgreSQL retains proposals and reviews as append-only records. A custom binding routes alerts through normal human approval gates. Detaching leaves existing case snapshots unchanged. The service trusts the source label supplied by authenticated senders. Scope forwarding credentials and validate labels at the collection boundary.

GET /rules lists the newest 50 proposals with decisions. Pass before with the last numeric ID to page backwards. POST /rules accepts source, event_type, template, team and reason. POST /rules/{id}/reviews accepts decision and reason. The case decision run requires an operator, template, revision and comment. It requests approval without dispatching the action. Use different accounts for authors, reviewers and analysts. For old lab environments add owner and contributor keys before running verification.

## Enterprise sign-in

The same-origin console supports a single OpenID Connect issuer. Configure an HTTPS origin in CONSOLE_URL and register that origin plus /api/auth/callback as the exact redirect URI. Terminate TLS at a trusted reverse proxy. Exclude query strings from its callback logs. Use a confidential client supporting authorization code, S256 PKCE, client_secret_post, discovery, single-audience RS256 ID tokens and an array claim containing application roles. See [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) and [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html).

Set OIDC_ISSUER to the tenant-specific issuer, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET from a secret store. OIDC_ROLE_CLAIM defaults to roles. Provide OIDC_ROLE_MAP as a JSON object, for example `{"SOC.Read":"viewer","SOC.IR":"analyst","SOC.Chief":"ciso","SOC.Author":"owner","SOC.Review":"contributor","SOC.Run":"operator"}`. Each sign-in must resolve to exactly one distinct human role. Configure MFA at the issuer. OIDC_REQUIRED_AMR optionally checks an exact value in the amr array when the provider supplies one. Test with a non-production account first.

Set OIDC_REQUIRED=true to refuse human API keys while retaining the automation key for ingestion. Keep at least one configured ingestion principal. Enroll users and verify mappings before enforcement. Sessions expire within 15 minutes or earlier at ID token expiry. The console keeps an opaque handle in a secure HttpOnly cookie. Local sign-out invalidates the session and does not sign the browser out of the upstream provider. Membership changes take effect on the next login. Audit IDs are prefixed oidc- and derived from the issuer and subject. Clear login_sessions with an authorized database administrator when revoking sessions urgently or restoring a backup.

## Provider event intake

[Event intake and investigation](docs/Event-intake.md) covers Microsoft 365 audit activity, AWS CloudTrail, Google Cloud audit entries and CEF network records. Forward batches to POST /api/events and use Events to search activity without opening an incident for every log. An optional Docker receiver handles CEF over mutual TLS. Live source forwarding and the listener are disabled by default.

## Integration contracts

All service routes also accept the /api prefix. Send Authorization Bearer credentials and an Idempotency-Key unique per source event. Reuse the same payload for retries. A conflicting key returns 409.

- POST /telemetry accepts source, event_type, severity, timestamp, raw_log and optional source_ip, destination_ip, entity, event_id and attributes. Use stable entities scoped to your organization. POST /alerts/ is an alias. POST /integrations/wazuh/webhook requires bearer authentication, a unique string id in the JSON body and a signed request. Set WAZUH_SIGNING_SECRET to an independent random secret of at least 32 characters. The forwarder sends Unix seconds in X-NexSentra-Timestamp and the lowercase hex HMAC-SHA256 of the timestamp, a period and the exact body bytes in X-NexSentra-Signature. Use the secret as UTF-8 text. Requests expire after five minutes. Omit Idempotency-Key for this adapter and reuse the signed body id for retries. The endpoint accepts a Wazuh rule with level and optional data, agent, timestamp and full_log. Additional products can use a forwarder supplying the normalized envelope.
- GET /workspace, /cases/{id}, /metrics and /incidents/{id}/report provide the console data. POST /cases/{id}/decisions requires revision, action and comment. Close also needs classification. The former unrestricted status mutation routes have been retired.
- CONTEXT_URL accepts an HTTPS POST with entity, source_ip, event_type and indicators. Supply a JSON object with criticality, privilege, sandbox_verdict, clicked, compromised, c2 and other approved evidence. The provider overrides incoming attributes. A missing provider leaves source attributes in use. Only a trusted gateway can return automation_authorized=true with a malicious verdict, low criticality and standard privilege. The provider must echo entity, event_type and source_ip. Set ALLOW_AUTOMATIC_RESPONSE=true only after validating the provider. This allows automatic messaging response for multi-user phishing without a reported click or automatic identity response for an MFA-negative geo anomaly. Leave this permission disabled unless the gateway validates all targets and policy eligibility. Configure only trusted senders. VIRUSTOTAL_API_KEY enables external lookups. Check data sharing policy first. The service limits extracted indicators and records truncation in context.
- RESPONSE_URL enables live dispatch through a customer-operated HTTPS adapter. RESPONSE_TOKEN is a bearer credential. Accept operation contain or recover, case_id, owner, stage, policy, approved_by and request_id. Resolve targets from trusted inventory and reject ambiguous targets. Deduplicate by Idempotency-Key across restarts. Return HTTP 200 with status completed, matching request_id and a receipt only after confirming the operation. Recovery must reconcile earlier receipts. A provider returning 202 requires a gateway that polls to completion.
- TICKET_URL receives a case snapshot and journal for upsert by case_id. CONTEXT_TOKEN and TICKET_TOKEN are bearer credentials. NEXSENTRA_NOTIFICATION_WEBHOOK_URL accepts a Slack-compatible text payload. Set CONSOLE_URL for case links. Jobs retry after 5, 25 and 125 seconds. Review failed jobs and vendor receipts before retry. No live credentials are bundled.

### Slack decisions

For interactive reviews use the same Slack app for NEXSENTRA_NOTIFICATION_WEBHOOK_URL and the HTTPS callback /api/integrations/slack/actions. Enable Slack interactivity and set SLACK_INTERACTIVE=true, SLACK_TEAM_ID, SLACK_CHANNEL_ID, SLACK_APP_ID and SLACK_SIGNING_SECRET. Set SLACK_REVIEWERS to a JSON object mapping exact Slack user IDs to analyst or ciso. For example `{"U12345":"analyst"}`. Restrict the channel and review membership regularly. The card includes entity, policy name, requested actions, mode and a link. Review the full target list in NexSentra before confirming. The integration verifies the [Slack signature](https://docs.slack.dev/authentication/verifying-requests-from-slack/), timestamp, workspace, app, channel and reviewer. Buttons expire after 15 minutes and a changed case revision invalidates them. Approval invokes the existing state transition, including the CISO gate. Open the case for stale requests. This optional identity mapping is independent of console OIDC. Leave it off when console authentication is mandatory for every decision.

### Teams incident leadership notifications

Each P1 case gets a CISO job and an IT director job. A trusted context response with boolean `breach_suspected` set to true and matching entity, source IP and event type also triggers Legal, raises the case to P1 and prevents automatic containment. Inbound telemetry cannot set this trusted flag. For an open P1, analysts can enter their rationale and select **Suspected data breach** then **Flag breach for Legal**. This leaves containment approval separate. An unconfigured route records a disabled job. Simulation suppresses outbound Teams requests.

To enable the optional integration, set up three dedicated [Teams Workflows webhook triggers](https://learn.microsoft.com/en-us/connectors/teams#when-a-teams-webhook-request-is-received) that accept Adaptive Cards. This adapter requires signed URL access without an additional OAuth exchange. Use it only where tenant policy allows this. Assign trusted workflow owners and private destination channels. Store the signed URLs as TEAMS_CISO_WEBHOOK, TEAMS_IT_WEBHOOK and TEAMS_LEGAL_WEBHOOK in protected runtime configuration. Set CONSOLE_URL to the protected HTTPS origin and include `-f docker-compose.yml -f deploy/compose/compose.teams.yml` on Compose calls. Use the same files during upgrades. The standard deploy/deploy.sh handles the base stack only.

The worker sends the audience, case number, stage, instruction and authenticated console link. Cards contain no raw logs, names or approval buttons. Verify the destination and workflow run history in an approved test tenant before enabling production delivery. Accepted means the webhook accepted the request. Confirm downstream delivery separately. Requests carry a stable Idempotency-Key header. Configure workflow deduplication before enabling retries, especially after ambiguous failures. Operator replay is available for failed jobs. Disabled jobs are never backfilled.

### Jira Cloud

JIRA_SITE takes priority over TICKET_URL. Configure the exact HTTPS tenant root ending in .atlassian.net, JIRA_PROJECT as an uppercase project key, JIRA_NAMESPACE as a unique stable lowercase deployment name, JIRA_EMAIL and JIRA_TOKEN for a dedicated account. Set JIRA_ISSUE_TYPE to an issue type allowed by the project. Supply permissions to search, create and edit issues with labels, summary and description. Extra mandatory project fields require adapter changes. See the [Jira issues API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/) and [issue search API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/).

The worker uses a per-case label to reconcile existing issues and stores the returned issue key as the delivery receipt. It replaces the issue summary and description with the latest case state and up to 100 journal event names, timestamps and actors. Raw evidence and analyst comments stay in NexSentra. It does not change Jira workflow transitions. An ambiguous search fails the job. Search indexing lag after an interrupted create can produce duplicate tickets. Check Jira before retrying and keep manual notes in Jira comments.

## Optional Microsoft 365 audit collector

Follow [Microsoft 365 audit collection](docs/Microsoft365.md) for the tenant-scoped read-only collector. It reads existing audit subscriptions into Events using a separate Docker service. It is disabled by default.

## Optional Microsoft Graph collector

The default stack performs no Microsoft cloud requests. To enable the separate collector, use one authorized global-cloud tenant per installation. Set GRAPH_TENANT_ID to its UUID, GRAPH_CLIENT_ID and GRAPH_CLIENT_SECRET to the credentials for a read-only workload, and GRAPH_INGEST_KEY to a dedicated automation principal's secret in NEXSENTRA_API_KEYS. Set GRAPH_STREAMS to alerts, signins or both comma-separated. Grant only the corresponding Graph application permissions with tenant administrator consent. Microsoft documents [SecurityAlert.Read.All for alerts](https://learn.microsoft.com/en-us/graph/api/security-list-alerts_v2?view=graph-rest-1.0) and [AuditLog.Read.All for sign-ins](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0). Confirm licensing and your data handling policy first. Full Defender alert JSON is retained as evidence. Configured enrichment providers may receive indicators extracted from that evidence.

After building the image, use `docker compose -f docker-compose.yml -f deploy/compose/compose.graph.yml up -d --no-build --wait` in the authorized installation. The graph service has no database credential and stores per-stream checkpoints in its own volume. Use both files for subsequent operations. Keep one collector per volume. It uses [client credentials](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow) and the public cloud discovery addresses. It accepts continuation links only on the expected Graph resource. Outbound redirects are disabled.

The first poll looks back about an hour, omitting the most recent minute. Subsequent polls overlap by five minutes. A failed page or missing API acknowledgement keeps the previous checkpoint. Duplicate alerts are keyed by tenant, ID and last update time. Sign-ins are keyed by source actor and ID. Defender alert revisions become separate evidence. They do not automatically close existing cases. Unrecognized events enter manual investigation. The collector may stall on malformed records or conflicting IDs. Investigate a stale health signal and provider status before resuming. Verify delayed events beyond the overlap separately. Run `sh scripts/quality/graph-config-check.sh` to test local checkpoint permissions without contacting Microsoft.

### Optional Defender response

See [Defender for Endpoint pilot](docs/Defender.md) for an opt-in driver with a separate application credential, individual device allowlist, CISO gate, durable submission record and asynchronous receipt verification. The Graph collector is read-only. Native response is disabled by default.

### Optional Entra response

See [Microsoft Entra session revocation](docs/Entra.md) for an opt-in, CISO-approved Graph action scoped to explicit member user IDs. It revokes sessions and requires the user to sign in again; it does not disable accounts or restore sessions. Use a separate application permission and secret from the read-only collector. Live tenant behavior has not been validated from this checkout.

## Inventory and threat intelligence

Administrators can import JSON snapshots from the Intelligence page. Each upload replaces **all entries for one kind and source**. Increment version when changing any data. An identical latest upload is idempotent and does not renew expiry. Empty lists retire a source. Expired versions never revive previous data. Snapshot limits are 5 MB, 5,000 items and 1 to 2,160 valid hours. Historical evidence keeps the original context.

| API | Snapshot example |
|---|---|
| POST /reference/assets | [Asset inventory](docs/samples/inventory.json) |
| POST /reference/indicators | [Indicator list](docs/samples/watchlist.json) |
| POST /reference/misp | [Published MISP event](docs/samples/misp.json) |
| POST /reference/stix | [STIX 2.1 indicator bundle](docs/samples/stix.json) |

For MISP, wrap each published Event with version, valid_hours and a stable source unique to that event stream. The importer accepts eligible non-deleted to_ids attributes for IP addresses, domains, hostnames, URLs and MD5, SHA-1 or SHA-256. It de-duplicates exact matches and labels them suspicious. Use the [MISP core format](https://www.misp-standard.org/rfc/misp-standard-core.html). This is snapshot ingestion, with no automatic pull from a MISP server.

For STIX, wrap a STIX 2.1 Bundle as `bundle` with `version`, `valid_hours` and a stable feed `source`. The importer accepts a deliberately small set of exact single-observable patterns for IPv4, IPv6, domains, URLs and MD5/SHA-1/SHA-256 file hashes. It rejects compound or unsupported patterns, revoked indicators, invalid timestamps and malformed values. Not-yet-valid and expired indicators are skipped. Per-indicator `valid_until` and snapshot expiry are both enforced. Confidence of 70 or above is labeled malicious; lower confidence is suspicious. Confidence is feed metadata, not independent verification. This endpoint imports snapshots and does not poll TAXII.

GET /reference returns the most recent 50 editions. GET /reference/hunt?value=... searches recorded entities and indicator values by exact match. Use before with the final edition ID or alert ID respectively to page backwards. The local detector checks up to 1,000 distinct values per category in the first 32 KiB of log text. External lookups are bounded separately. A suspicious feed match raises a low priority to at least P2. Malicious matches produce P1. A production administrator requires CISO approval. The worker checks inventory again before submitting a response and holds jobs whose approval requirements have increased. Review the updated inventory before resubmitting. The adapter should still validate targets and current permissions at execution time.

## Investigation context

New alerts capture a local snapshot in the same transaction as the case journal. In an investigation, select the alert in **Investigation context**. Open a case number to inspect an earlier incident, or select a sign-in time to read its source record.

- Case links use the preceding 30 days of receipt time and the same live or simulation mode. They exclude the current case. The panel lists up to ten earlier cases for this entity and ten recent case and indicator pairs involving other entities. Indicator matching uses the values sampled for prevalence during enrichment. Use Intelligence to search more records.
- Sign-in totals use event time and exact normalized entity identifiers across forwarded identity sources. The window includes the 30-day boundary and excludes the triggering timestamp. Only the latest ten sign-ins are linked. A name match across providers needs analyst verification. Coverage depends on forwarded records available at ingestion.
- These snapshots give analysts context without authorizing actions or changing risk. Later arrivals do not rewrite earlier evidence. Use distinct entity namespaces within a deployment and restrict access to raw identity data.

## Scheduled analytics

Use **Analytics** to create a local detection. An owner proposes an immutable rule with a change reference in the reason. A different contributor previews matches and chooses enable or reject. To retire a rule, a contributor selects disable and supplies a reason. Replacements require a new review. Preserve your approved definition in version control. The API stores proposals and reviews separately from Git.

1. Choose alerts, provider events or sign-ins. Filter by source, event type or sign-in outcome where applicable. Exclusions match exact lowercased entity identifiers.
2. Choose a threshold for records, distinct sources, distinct alert types or distinct nonempty sign-in countries. Each query groups by entity. For example, three distinct alert types in 15 minutes can identify a multi-stage incident. Review normal traffic in the preview before activation.
3. Choose a 5, 10, 15, 30 or 60 minute interval. Preview shows up to 25 groups in the trailing interval without creating alerts. On activation the first window ends at approval and includes the preceding interval. Subsequent windows start at the previous end and exclude the new end. UTC receipt times determine membership. Observed timestamps determine the earliest event in each match.
4. Each matching entity produces one alert from the reserved source `analytics` with event type `analytic_<id>`. To use a playbook, separately propose and approve that exact binding in Playbooks. Otherwise the case enters manual investigation. Built-in analytics output from this source is excluded from aggregate alert inputs. Evidence stores the rule, count and up to 100 input keys. Use Run history to open related cases and review the last 20 windows and 50 matches.
5. The worker waits 20 seconds after window end for pending transactions. Pending windows survive downtime. An interrupted transaction rolls back its match and progress marker together. Workers skip locked schedules and temporarily defer failed rules. Prometheus tracks the oldest due window as nexsentra_analytics_delay_seconds. The detection delay rule includes a two-minute backlog threshold.

Windows use local PostgreSQL records. Records committed after their window has been scanned can be missed. Validate source latency, entity naming and expected volume before enabling a rule. The builder supports the aggregate operations above and does not execute KQL, SQL or user scripts. The built-in identity checks below run independently.

## Identity behavior scoring

The Behavior page records an immutable, explainable assessment for each forwarded sign-in. A per-user, per-source baseline uses up to 128 prior successful sign-ins across the previous 30 days. It needs 20 comparable samples across at least five distinct days. The leave-one-out three-neighbor score compares app, device, approximate network, country and time of day. It flags only two or more unseen dimensions above a user-relative 95th percentile with a fixed score floor. Missing fields reduce sample comparability. This is a local heuristic, not a trained or validated ML model.

Entra interactive coordinates can also trigger an impossible-travel review when distance exceeds 500 km and the lower-bound speed exceeds 1,000 km/h. Same-address pairs and invalid coordinates are ignored. Events arriving late can still pair with a later event already received. Country and network are approximate signals. Service-account, VPN and proxy patterns require analyst calibration before use.

Behavior signals create investigation alerts. They do not authorize automatic containment. The Behavior page and original sign-in endpoint require analyst, CISO or admin access. Scheduled account lockout, user disabling and session revocation remain approval-gated.

## Identity analytics and exceptions

POST single JSON records to /integrations/entra/signin or /integrations/cloudtrail/signin with an automation credential. Use a separate actor for every feed. Entra accepts id, userPrincipalName, createdDateTime, status.errorCode and optional location.countryOrRegion, ipAddress and riskLevelDuringSignIn. High risk or a successful sign-in from a new country after five located successes within 30 days opens an alert immediately. CloudTrail accepts ConsoleLogin events with eventID, eventTime, userIdentity.arn, responseElements.ConsoleLogin and optional sourceIPAddress. Only forward real IP values. Both adapters use the vendor event identifier for deduplication.

The PostgreSQL worker checks every ten seconds for five failures in a sliding five-minute window per actor, source and entity. It processes one group of up to 100 failures per scan with a 24-hour intake lookback. View the underlying records with GET /signins/{key}. The detection stores sign-in keys in case evidence. This is a limited rules engine. It does not run KQL or perform ML fusion.

The benign list in policies.json starts empty. Each exception must exactly match actor, source, event_type and entity. Only a fresh P4 manual case can close automatically with a matching trusted benign confirmation, standard privilege, low criticality and no adverse indicator. Record each exception through a reviewed policy change. Keep production secrets out of staging.

## Delivery and continuity

Run `sh scripts/quality/verify.sh` with optional connectors unset. The script generates a separate .lab.env for staging and replica drills. Preserve it with the test volumes and keep it out of Git. It starts a separate nexsentra-lab Compose project on port 18081 and creates synthetic records twice across a worker restart. Stop it with `docker compose --env-file .lab.env -p nexsentra-lab down --remove-orphans`. The GitHub Actions workflow runs lint, image build, staging smoke checks, Chrome, load, monitoring, failover and a Trivy scan that blocks fixed critical/high findings. It generates an SPDX SBOM for the exact tested image. Dependabot checks Actions, npm, Python and base image updates weekly. The workflow also requests a quarterly rehearsal at 04:17 UTC on the first day of January, April, July and October. Review the staging-results artifact and job logs for each run. Version tags promote the same image to GHCR after the production environment gate; when repository visibility and plan allow, the workflow attests its provenance and SBOM. Configure required reviewers, branch rules and artifact attestations in GitHub. Deploy a published image by setting NEXSENTRA_IMAGE to its registry reference, pulling it and running Compose with --no-build. No remote deployment destination is configured.

The application Dockerfile pins both base images by digest; Compose pins PostgreSQL 16, Prometheus and HAProxy by digest. The Python constraints file fixes direct and transitive versions. Review the constraints and base digests together when updating dependencies. Run `python3 scripts/quality/inventory.py` after building to verify the installed Python set and produce release-inventory.json. It records the local image ID, build input checksums, runtime image digests, OS packages and npm lock entries, including optional and development packages. The inventory is not a vulnerability scan; the hosted delivery workflow runs Trivy against the built image and blocks fixable critical/high findings.

Run `python3 scripts/quality/release-check.py` from the Linux Docker host after generating the inventory to rehearse export, checksum validation, reload and rejection of a corrupted copy in a temporary directory. The tag workflow checks the local image ID before saving, then verifies the compressed archive checksum and reloaded image ID before publishing. The checksum travels in the same artifact and detects accidental corruption. Maintain independent approvals and artifact provenance controls.

For optional deployment, provision a dedicated trusted Linux runner labelled nexsentra with authenticated GHCR pull access. Limit runner access to reviewed release workflows. Set required reviewers on deployment and production and restrict tag creation. Set NEXSENTRA_INSTALL_DIR and NEXSENTRA_BACKUP_DIR to absolute paths on the runner and set repository variable NEXSENTRA_DEPLOY to enabled after staging acceptance. The script assumes an existing running Compose deployment, an encrypted backup directory, the same PostgreSQL major version, stable project name and a maintenance window. It pauses writers, saves a dump and the previous image ID and manifest, upgrades by digest and checks health. Include `--env-file .env --env-file release.env` on subsequent Compose calls. An upgrade failure requires operator review and can leave services stopped. Restore to an isolated volume before switching back. A dump listing checks readability only. The staging test restores database contents and verifies counts without restoring grants. Run `python3 scripts/quality/upgrade-check.py` after building to test schema migration, runtime grants, journal continuity and a separate pre-upgrade snapshot restore. This drill uses a disposable PostgreSQL project. An actual release also requires an application rollback rehearsal with the previous image and a plan for any events received since backup.

See [Backup and audit retention](docs/Retention.md) for the operator export, isolated restore and optional S3 Object Lock checks. Follow [the outage runbook](docs/Manual-response.pdf) while offline.

Delivery shows connector configuration, queue totals and failures. Configuration status does not test connectivity. Operators and admins can retry exhausted ticket or notification jobs with a recorded reason. The same idempotency key is reused. Response retries stay in the case. Every ten seconds the worker checks open incidents and records one reminder per deadline per case. P1 approval reminders use five minutes from the latest recorded approval pause, falling back to creation for older cases. Resolution reminders use two hours for P1 and eight hours for P2. Configure the notification webhook for external delivery.

For optional local browser verification, run `node scripts/quality/console-check.cjs` with Playwright available to Node and Chrome installed. The script uses the generated viewer credential on port 8080 and makes no case changes. Add --staging with the verification stack running to exercise owner and contributor screens against disposable rules on port 18081.

## Reviews and performance

The Reviews page lists manually closed P1 and P2 cases, false positives, missed detections and mismatched predictions. Record findings, impact, gaps, next action, owner and whether to retain, tune or add a rule. For changes, include a reviewed change reference or matching proposal. A different contributor or CISO returns or verifies the submission. A linked proposal must be active before verification. External references require manual validation. Each decision appends a case entry and queues ticket synchronization. A review never changes policy by itself.

Use GET /api/metrics?month=YYYY-MM&mode=simulation or choose live or all. Month boundaries are UTC. Closure durations use cases closed that month. Approval latency starts at the recorded pause. False positives use the current classifications of alerts received that month. Live containment uses cases created that month. The current UTC quarter compares predictions to human closure labels per playbook and flags disagreement above 15%. Detection delay uses observed-to-ingested time as a proxy. Empty metrics show a dash. Compare P1 and P2 closure to 120 and 480 minutes, approval to five minutes and false positives to 15%. Simulations do not count as live successes. These are targets, not measured production outcomes.

## Service monitoring

With the default stack healthy, run `python3 scripts/quality/monitor.py` from the Docker host. Open [Prometheus alerts](http://127.0.0.1:9090/alerts) locally. The script loads the monitor credential generated by scripts/ops/bootstrap.py, validates the configuration and seven rules, and checks for a fresh authenticated scrape and a ready worker. Older installations need a dedicated monitor entry in NEXSENTRA_API_KEYS and a restart. For an external collector supply its credential as an Authorization bearer token to GET /api/monitoring. Keep the collector and its credentials private.

The rules cover API availability, worker heartbeat, detection scan age, queue delay, failed jobs, overdue P1 approvals and overdue P1/P2 closures. Configure Alertmanager routing and test an on-call notification before relying on paging. The supplied configuration evaluates alerts locally.

After `sh scripts/quality/verify.sh`, run `python3 scripts/quality/staging-load.py` and `python3 scripts/quality/monitor.py --staging`. The load test pauses the staging worker and measures duplicate ingestion and disabled queue deliveries. Use a disposable lab only. Staging monitoring listens on loopback port 19090. To stop the optional collector use `docker stop nexsentra-lab-prometheus-1` for staging or `docker stop nexsentra-prometheus-1` for the default project.

## Replica and failover checks

Use `docker compose -f docker-compose.yml -f deploy/compose/compose.replicas.yml up -d --no-build --wait` for the optional two-API, two-worker layout. Use both files for subsequent commands. The overlay requires Compose support for !reset. It places HAProxy on the loopback port and routes traffic to ready APIs. The single-host release script targets the default layout. Use a separately planned release procedure for the overlay.

Run `sh scripts/quality/failover.sh` after the local build to start an isolated drill on 18082. The drill sends duplicate events and competing approvals, stops one API and one worker, waits for health checks, exercises the smoke suite and restores both replicas. It stops the drill containers on success. This checks application replica loss on one Docker host. PostgreSQL, the ingress proxy and the host remain single points of failure. A provider outage, in-flight request interruption or database primary loss requires separate testing.

See [PostgreSQL continuity](docs/PostgreSQL.md) for the optional synchronous standby, writer selection and isolated promotion drill. This requires a separate fresh installation.

## Remaining deployment work

Automated context and live containment beyond the narrow Defender and Entra pilots still require vendor adapters. Cloud polling beyond Graph alerts, Entra sign-ins and Microsoft 365 audit subscriptions, arbitrary KQL and managed ML correlation, tenant isolation, production identity enrollment, independent immutable storage, HA failover and automatic detection tuning are not established by this deployment. Run a separate installation per trust boundary.
