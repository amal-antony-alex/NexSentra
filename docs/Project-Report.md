# NexSentra

Next-generation security operations and centralized threat response.

## Executive summary

NexSentra is a portfolio-scale security operations platform that demonstrates how alerts move from ingestion through validation, enrichment, investigation, approval, response, recovery and post-incident review. It is packaged for Docker Compose with a React analyst console, a FastAPI service, PostgreSQL persistence, an independent worker and Prometheus monitoring.

The design borrows the operational pattern used by platforms such as Microsoft Sentinel: connectors ingest provider events, detections and playbook policy create cases, analysts approve disruptive actions, and case outcomes inform reviews. NexSentra is an independent implementation. It does not require a Sentinel workspace and does not claim product parity or production certification.

## Architecture

```mermaid
flowchart LR
  subgraph Sources[Security sources]
    Graph[Microsoft Graph alerts and sign-ins]
    M365[Microsoft 365 audit]
    Forwarders[AWS, GCP, Wazuh, CEF and webhooks]
    TI[MISP snapshots and VirusTotal]
    Assets[CMDB and indicator inventory]
  end
  Graph --> Intake
  M365 --> Intake
  Forwarders --> Intake
  Intake[Authenticated intake and normalization] --> Store[(PostgreSQL evidence and case journal)]
  TI --> Enrich[Read-only enrichment and ATT&CK mapping]
  Assets --> Enrich
  Store --> Detect[Rules, scheduled analytics and identity behavior]
  Enrich --> Detect
  Detect --> Cases[Incident and investigation console]
  Cases --> Approve{Role and approval gate}
  Approve -->|Approved| Worker[Durable response and ticket worker]
  Approve -->|Rejected or uncertain| Cases
  Worker --> MDE[Optional Defender endpoint action]
  Worker --> ENTRA[Optional Entra session revocation]
  Worker --> Gateway[Optional HTTPS response gateway]
  Worker --> Jira[Jira, Teams and Slack]
  Worker --> Store
  Store --> Review[Closure, findings, drift and KPI review]
  Prom[Prometheus] -. health and queue signals .-> Worker
  Prom -. API health .-> Intake
```

## Incident workflow

```text
Received → Validated → Enriched → Classified → Assigned
         → Investigating → Approval pending → Contained
         → Remediation → Recovery review → Classified closure
```

Each case has a revisioned state machine. Decisions append to an audit journal. Duplicate source events are idempotent. A changed inventory or elevated production/admin context can raise the required approval to CISO and hold a queued action. A provider timeout is treated as uncertain and must be reconciled before another action is sent.

## Detection and investigation

- Provider intake accepts Wazuh, Entra sign-ins, CloudTrail console sign-ins, Microsoft 365 audit activity, Defender XDR alerts, GCP audit records and CEF events. CEF can arrive through a separate mutual TLS receiver. The Event API also accepts normalized records from other forwarders.
- Detection includes event-specific case routing, threat-intelligence matches, burst sign-in failure detection and reviewed aggregate rules over alerts, provider events and sign-ins. Analytics definitions are reviewed before activation and execute as bounded queries rather than arbitrary KQL or SQL.
- Identity behavior review uses an explainable, per-user nearest-neighbor baseline with a minimum sample and historical impossible-travel correlation. The score is a heuristic. It is not a trained or independently validated ML model.
- Investigation snapshots include related cases, shared indicators, source sign-ins and event references. MITRE ATT&CK mappings are shown as candidate context that analysts can validate.
- Read-only enrichment can use local MISP and restricted STIX 2.1 snapshots, asset inventory and VirusTotal. External lookups are optional and should follow the organization’s data-sharing policy. STIX bundle import is available; TAXII polling is not built in.

## Playbooks

The reviewed policy catalog includes playbooks for phishing, malware or ransomware, suspicious sign-in, brute force and malicious IP investigations.

| Playbook | Investigation | Response path |
|---|---|---|
| Phishing | Sender, affected users, message identifiers, URLs and intelligence | Simulation by default. A configured response gateway can perform provider-specific quarantine and sender actions after its own target and policy checks. |
| Endpoint compromise | Defender alert, host identity, asset criticality, account context and indicators | Optional Defender for Endpoint isolation and recovery for an explicit device allowlist. CISO approval is required. |
| Identity anomaly | Sign-in history, country, IP, device and behavior assessment | Optional native Entra session revocation for explicit member IDs, gated by CISO approval. Other identity actions use an approval-gated gateway or analyst escalation. |
| Brute force or malicious IP | Failure window, source address, reputation and event history | Case, notification and ticketing workflow. Network enforcement needs a configured, independently validated response provider. |

Simulation is the default. Optional Defender isolation and Entra session revocation have native integrations with explicit allowlists and CISO approval. Other external containment actions use a configured HTTPS response contract and require a provider that validates targets and reports an idempotent receipt. A simulation result does not mean a provider action occurred.

## Roles and control boundaries

Role mappings support viewer, analyst, CISO, admin, operator, automation, owner, contributor, monitor and source-specific collectors. Owners propose reviewed rules; an independent contributor approves or rejects them. Operators can request an approved playbook; a different authorized reviewer approves the action. Production/admin risk requires CISO review. Raw sign-in evidence is limited to investigators. Monitor credentials can read metrics only.

The outbox records request identity and execution status. Immutable journal, evidence, review, provider event and assessment records support later investigation. Optional OIDC provides signed login sessions and role mapping. External connectors are off unless explicitly configured.

## Operations and delivery

- Docker Compose starts the API, worker and digest-pinned PostgreSQL. Alembic migrations run before services become ready. Prometheus and the optional replica proxy are digest-pinned as well.
- CI workflow checks lint, image build, staging smoke, browser navigation, load, monitoring, failover and release packaging. It blocks fixed critical/high image vulnerabilities, creates an SPDX SBOM, publishes the tested image by digest, and can attest image provenance and its SBOM. Dependabot checks GitHub Actions, npm, Python and Docker dependencies weekly. Version-tag publishing and deployment require protected repository environments and a configured runner.
- Prometheus checks API availability, worker heartbeat, detection age, queue delay, failed jobs and overdue incident targets. The provided rules need an Alertmanager destination before they can page an operator.
- Optional drills cover database export and restore, schema upgrades, runtime privileges, replica loss and staging throughput. Local drills do not establish production RPO, RTO or an external service level.

## Reproducing the local demonstration

1. Generate local credentials once with `python3 scripts/ops/bootstrap.py` and build with `sh deploy/build.sh`.
2. Start the Compose project with `docker compose up -d --no-build --wait`.
3. Open `http://localhost:8080` from Ubuntu or use the URL printed by `deploy/start.ps1` on Windows, ingest the synthetic phishing event, inspect the evidence and case timeline, and follow the simulated approval, remediation, recovery and closure flow.
4. Run `sh scripts/quality/verify.sh` for the isolated staging suite. Use `python3 scripts/quality/monitor.py` to validate the local Prometheus scrape.
5. Follow the connector guides before configuring any real tenant. Keep live response disabled until target allowlists, provider permissions, approval flow, receipt reconciliation and rollback are verified in a dedicated sandbox.

Local staging validation, including synthetic Graph, Microsoft 365, Defender, Entra, Jira, Teams and Slack responses, is recorded in [Acceptance.md](Acceptance.md). The latest local suite, migration/restore, replica, database promotion, load, monitoring, overlay and release-handoff checks passed. These checks do not contact real tenants or exercise the hosted GitHub workflow.

## Acceptance measures

The console reports case throughput, approval latency, false-positive classifications, response outcomes, detection-delay proxies and quarterly prediction drift. The project defines operational targets for P1/P2 response, false positives and independent approval, but local synthetic measurements are not evidence that these targets have been achieved in a production SOC. Each organization must define alert volume, source coverage, shift ownership, retention, escalation, and target service levels before production.

## Reference requirement coverage

| Reference requirement | Project implementation | Evidence or remaining work |
|---|---|---|
| Ingest Microsoft, cloud, network and third-party activity | Graph, Microsoft 365 collector, CloudTrail/GCP event normalization, Wazuh/webhook intake and optional mutual TLS CEF | Synthetic format and retry checks pass. Real source onboarding and field validation are tenant-specific. |
| Detect, normalize and map alerts | Normalized telemetry, scheduled aggregate analytics, sign-in detections, threat-intelligence matching and candidate ATT&CK mapping | Local staging checks pass. Arbitrary KQL, Microsoft Fusion ML and a managed SIEM are outside this implementation. |
| Triage, assign, tag, suppress and route | Triage scoring, reviewed source/event playbook bindings, ownership, severity, tags, benign exceptions and approval transitions | Workflow and governance checks pass. Production policy requires independent review and source validation. |
| Enrich cases | Parallel indicator lookups, MISP snapshots, VirusTotal, asset inventory, user sign-in history and linked investigations | Provider calls were synthetic or mocked in staging. Real enrichment needs approved credentials and data-sharing review. |
| Execute response actions safely | Approval-gated worker, native Defender endpoint and Entra session-revocation pilots, HTTPS response-provider contract, durable outbox and receipt checks | Provider and Microsoft API behavior were mocked. Real tenant permissions and operation require a customer sandbox; Exchange and firewall actions need approved vendor-specific adapters. |
| Notify, document and close | Teams, Slack, Jira, case reports, append-only audit, analyst classifications and post-incident findings | Local contract checks pass. Configure live notification destinations and validate delivery with owners. |
| Feed outcomes into tuning and governance | Reviews, false-positive labels, monthly/quarterly KPIs, drift tracking and separately approved rule changes | Synthetic reviews pass. Production rates and detection coverage remain unmeasured. |
| Package and deliver with CI/CD | Docker Compose, pinned image dependencies, GitHub Actions verification and gated tag/release workflow | Local verification passes. Hosted pipeline, protected branch settings and deployment rehearsal require repository administration. |

## Known gaps before production

- Enroll the organization’s OIDC provider, MFA, managed secrets and key rotation process.
- Obtain tenant permissions and validate actual Graph, Defender and Microsoft 365 payloads, rate limits, licensing and retention. Validate the Entra session-revocation pilot in a customer sandbox. Add approved native responders for email and network if required.
- Select the AWS, GCP, firewall and EDR forwarding or connector strategy and verify source mappings and data location.
- Configure external monitoring notification, on-call ownership, immutable off-host backups and retention periods.
- Establish multi-tenant isolation if one deployment must serve multiple organizations. The current operating model is one installation per trust boundary.
- Rehearse production capacity, queue saturation, outage recovery, RPO/RTO, failover and rollback with the target infrastructure.
- Protect Git branches, release tags and hosted CI environments, then run the remote release gate and deployment rehearsal.
- Configure the production and deployment environments, required reviewers, least-privilege self-hosted runner, branch protection and package visibility. Enable `NEXSENTRA_ATTESTATIONS` when the repository plan supports attestations for its visibility. The hosted workflow itself has not run from this local checkout.
- Tune detections with representative benign traffic and adversary simulations; record false-positive rate and ATT&CK coverage before authorizing automation.

The project is an educational and portfolio implementation of an enterprise SOAR workflow. Production acceptance, compliance certification and vendor-side execution require organization-specific engineering and evidence.

## References

- [Enterprise SOC Setup: SIEM, SOAR and Threat Intel Pipeline Architecture](https://www.e-cloud.web.tr/en/blog/kurumsal-soc-kurulumu-siem-soar-threat-intel/)
- [NexSentra local acceptance record](Acceptance.md)
- [NexSentra deployment and connector guide](../README.md)
- [NexSentra manual response runbook](Manual-response.pdf)
