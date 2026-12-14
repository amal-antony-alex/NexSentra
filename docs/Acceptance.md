# NexSentra acceptance record

Local validation used Windows, Ubuntu under WSL, Docker Compose, PostgreSQL 16 and Chrome. Synthetic records stayed in isolated staging and drill projects. Live connectors were disabled. The primary project uses a separate volume and separate credentials. Both API instances rejected the other installation's viewer token with HTTP 401. The original SQLite database was left in place. The latest code passed `sh scripts/quality/verify.sh`, the optional connector overlay checks, the latest-head schema/restore drill, replica failover, PostgreSQL promotion, staging load and monitoring checks. Hosted GitHub Actions and real third-party tenants were not used.

| Area | Local result | Evidence to reproduce |
|---|---|---|
| Image handoff | Checked 31 pinned Python packages, enumerated 87 OS packages and 168 npm lock entries. Recorded digest-pinned PostgreSQL, Prometheus and HAProxy refs. Exported and loaded the app image locally, verified matching ID and rejected a corrupted archive. | python3 scripts/quality/inventory.py then python3 scripts/quality/release-check.py |
| Build and delivery | Image built, ESLint passed, workflow dependency chain parsed, shell syntax passed; release pipeline now blocks fixable critical/high image findings, generates an SPDX SBOM and supports GitHub provenance/SBOM attestation | npm run lint --prefix frontend, `sh scripts/quality/verify.sh` and the delivery workflow. Hosted release and vulnerability scan have not run from this checkout. |
| Case lifecycle | Phishing, malware and identity anomaly passed through simulated containment, remediation, recovery and classified closure before and after a worker restart | scripts/quality/smoke.py |
| Controls | Unauthorized and viewer requests denied, CISO gate enforced, duplicate evidence deduplicated, stale approvals refused and rejection produced no containment job | scripts/quality/smoke.py |
| Provider activity | Four synthetic sources ingested, repeated and conflicting IDs handled, invalid batches rolled back, viewer raw access refused, Chrome inspection and four-source aggregate matched one investigation | scripts/quality/smoke.py and scripts/quality/console-check.cjs --lab-only --staging |
| CEF receiving | Loopback mutual TLS with temporary CA, missing or unlisted certificate denied, allowed client scope, queued outage recovery and quarantine against staging API | scripts/quality/syslog-check.py |
| Scheduled analytics | Enabled a reviewed rule, compared preview to two worker matches, verified exclusions, original evidence IDs, separate routing and approval, and disabled the rule. Chrome also exercised a sign-in draft and independent rejection. | scripts/quality/smoke.py and scripts/quality/console-check.cjs --lab-only --staging |
| Analytics recovery | Verified time boundaries, normalized countries, sign-in outcomes, database privileges, rollback after injected interruption, cursor resumption and a zero-match interval | scripts/quality/analytics-check.py via sh scripts/quality/verify.sh |
| Detection | Wazuh correlation, high-risk Entra sign-in and five failed CloudTrail sign-ins grouped into one alert passed | scripts/quality/smoke.py |
| Identity behavior | Tested per-identity baseline minimum, leave-one-out nearest-neighbor scoring, historical impossible-travel pairing and investigator-only review page | scripts/quality/behavior-check.py and Chrome console check |
| Identity | Signed test tokens, issuer and audience checks, MFA and role mapping, origin checks, logout and key restrictions passed with simulated OIDC transport | scripts/quality/identity-check.py |
| Governance | Rule proposal, review, activation, detachment, built-in override denial and operator approval gate passed | scripts/quality/smoke.py and scripts/quality/console-check.cjs --staging |
| P1 notifications | Isolated Teams card checks for CISO, IT director and Legal, accepted response semantics, disabled simulation, URL and redirect checks, untrusted flag rejection, independent approval and duplicate prevention | scripts/quality/smoke.py, scripts/quality/contracts.py, scripts/quality/channel-check.py and sh scripts/quality/graph-config-check.sh |
| Investigation | Verified shared file hash, prior incidents, sign-in time boundaries, snapshot preservation and navigation to an associated case in Chrome | scripts/quality/smoke.py and scripts/quality/console-check.cjs --lab-only --staging |
| Messaging | Signed Slack approval, invalid signature denial and replay rejection passed. Jira creation and update used mocked HTTP | scripts/quality/channel-check.py |
| Intelligence | Administrator upload and historical alert navigation in Chrome, feed versioning, withdrawn indicators, inventory precedence, expiry, and CISO reapproval on reclassification | scripts/quality/smoke.py, scripts/quality/contracts.py and scripts/quality/console-check.cjs --lab-only --staging |
| STIX indicators | STIX 2.1 IP, domain, URL and hash parsing, confidence classification, validity window, revoked indicator, compound-pattern rejection and snapshot matching | scripts/quality/stix-check.py via sh scripts/quality/verify.sh |
| Provider boundaries | Mocked receipts checked, simulation made no response request, automatic actions required opt-in and matching trusted context | scripts/quality/contracts.py |
| Operations | Runtime permissions, reviewed benign exception, reminder deduplication and operator replay passed | scripts/quality/contracts.py |
| Replica loss | Two APIs and two workers ran behind HAProxy. The full smoke suite passed with one API and one worker stopped. The duplicate test passed before and after restoration. | sh scripts/quality/failover.sh |
| Concurrency | Sixteen duplicate deliveries created one alert. Eight competing approvals queued one simulated response. | scripts/quality/concurrency.py through scripts/quality/failover.sh |
| Microsoft 365 audit | Tenant-specific writer refused read access, wrong organization and wrong event formats. Mocked provider pagination, throttling, incomplete receipts, checkpoint recovery and exactly 102 stored records verified against staging | scripts/quality/m365-check.py and sh scripts/quality/graph-config-check.sh |
| Microsoft Graph | Synthetic OAuth, two-page delivery, retry and checkpoint recovery against the staging API. Non-root checkpoint storage verified separately | scripts/quality/graph-check.py and sh scripts/quality/graph-config-check.sh |
| Defender | Verified device allowlist, CISO gate, monitoring window, durable dispatch reservation, refusal to resubmit after a lost receipt and matching isolation and recovery confirmations with vendor calls mocked | scripts/quality/defender-check.py |
| Entra session revocation | Verified exact tenant/user allowlist, collector identity, high-risk successful sign-in selection, CISO gate, immutable reservation and Graph acknowledgement, no replay or false success after an ambiguous response, propagation polling and non-restorative recovery with Graph mocked | scripts/quality/entra-check.py via `sh scripts/quality/verify.sh`; overlay validation via `sh scripts/quality/graph-config-check.sh` |
| Audit retention | Real dump and restore, session exclusion, journal protection, rejection of altered dump and simulated invalid storage receipts | python3 scripts/quality/archive-check.py |
| Primary failure | Confirmed synchronous journal replication, terminated a disposable primary, promoted its standby and verified matching evidence, journal, deduplication and one queued response | python3 scripts/quality/db-drill.py |
| Upgrade | Upgraded an isolated version 6 schema through the current head, verified journal continuity, immutable Entra tables, runtime grants and a separate pre-upgrade restore | python3 scripts/quality/upgrade-check.py |
| Restore | Dump restored in a network-isolated disposable database, matching evidence count and nonempty journal verified | scripts/quality/restore-check.sh |
| Console | Viewer login, twelve sections and logout passed on local Chrome. WSL launcher address was reached from Windows PowerShell and returned database-ready status. | scripts/quality/console-check.cjs and local /ready request |

## Additional staging checks

- Chrome verified review submission and independent verification. API tests covered the return path, stale decisions, human-only review samples, quarterly disagreement at and above 15%, and performance filtering by mode.
- Prometheus authenticated to staging and returned a fresh worker heartbeat. Seven rules passed configuration checks. The monitoring credential was denied access to case data and ingestion.
- On 14 December 2026 eight clients sent 125 requests with the staging worker paused. All 100 unique alerts persisted once, 25 repeats were deduplicated and 200 queued jobs drained in 3.18 seconds after resumption. Throughput was 22.46 requests per second and p95 response time was 529.13 ms. These figures describe one local synthetic run with external deliveries disabled. Run `python3 scripts/quality/staging-load.py` to generate a new staging-results.json.

## Production acceptance still required

1. Select the operating boundary and capacity. Test load, queue saturation, event loss, outage recovery and measured RPO and RTO. The restore drill does not demonstrate automatic failover.
2. Connect identity management, MFA and secret rotation. Review access to the audit trail and raw sign-in records. Configure independent retention and off-host backups. Resolve the UTC deprecation warning before upgrading the Python runtime.
3. Select approved vendors, verify field mappings and inventory, and test adapters in a sandbox. Prove response and recovery receipts and duplicate handling with each provider. Do not interpret a simulated isolation as an endpoint change.
4. Protect reviewed branches, environments, release tags and dedicated runners. Run the hosted pipeline and an upgrade and rollback rehearsal. Exclude the original tracked SQLite database and sensitive project documentation from any public distribution.
5. Establish on-call ownership and a monitoring destination. Measure live response, false-positive rate and quarterly disagreement before approving automatic policy changes.
6. Review automated Dependabot proposals, set branch protection to require the staging and security gates, and enable image attestations on the selected GitHub plan before accepting releases.

These checks do not establish production service levels, compliance certification, Sentinel feature parity or third-party connectivity.
