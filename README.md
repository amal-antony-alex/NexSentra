# NexSentra

**A centralized Security Operations and Incident Response platform.**

NexSentra is a self-hostable security operations console built around alert ingestion, investigation, threat intelligence, human-approved response workflows and operational visibility. It combines a React dashboard, FastAPI backend, PostgreSQL database and background worker in a Docker Compose deployment.

> External response actions run in **simulation mode by default**. Live integrations and containment require explicit configuration and appropriate approvals.

## Dashboard

<!-- Add your screenshots to docs/images/ using these filenames. -->
<p align="center">
  <img src="docs/images/dashboard-overview.png" alt="NexSentra dashboard overview" width="49%">
  <img src="docs/images/incident-investigation.png" alt="NexSentra incident investigation dashboard" width="49%">
</p>

## Key capabilities

- **Alert and event management** — ingest, normalize, deduplicate and investigate security telemetry through a centralized console.
- **Incident response workflows** — manage case decisions, evidence, approvals, containment and recovery with a recorded audit trail.
- **Threat intelligence** — import asset inventories and indicator snapshots, including MISP and STIX 2.1 data.
- **Detection and analytics** — use scheduled aggregate detections, identity behaviour signals and investigation context to support analyst decisions.
- **Human-in-the-loop governance** — separate rule authorship, review and operational decisions; sensitive production actions require the appropriate authorization.
- **Integrations and notifications** — connect supported security and cloud sources, ticketing systems and collaboration platforms.
- **Operational monitoring** — monitor API availability, worker health, queue delays, failed jobs and incident response deadlines.
- **Deployment and delivery checks** — Docker-based deployment, database migrations, staging verification, image scanning and release workflows.

## Architecture

```text
Security / Cloud Event Sources
            |
            v
   FastAPI Ingestion API
            |
            v
 Normalization & Enrichment
            |
            v
 PostgreSQL  <----> Background Worker
            |                |
            v                v
     React Console     Response / Integration
            |                |
            +-------+--------+
                    |
          Analyst Review & Approval
```

The application is packaged into a Docker image. Docker Compose provisions PostgreSQL 16, applies Alembic migrations and starts the API and a separate database-backed worker. The React console is served through the application deployment.

## Technology stack

| Layer | Technologies |
|---|---|
| Frontend | React |
| Backend | Python, FastAPI |
| Database | PostgreSQL 16, Alembic |
| Background processing | Database-backed worker |
| Deployment | Docker, Docker Compose, WSL |
| Monitoring | Prometheus |
| Proxy / routing | HAProxy (optional deployment configuration) |
| Security integrations | Wazuh, Microsoft Graph, Microsoft 365 audit, Entra sign-ins, AWS CloudTrail, CEF |
| Collaboration and ticketing | Slack, Microsoft Teams, Jira Cloud |

## Run locally

### Prerequisites

- Docker Engine and Docker Compose
- Ubuntu on WSL for the Windows launcher
- Python 3 for the Linux/WSL setup scripts

### Windows (PowerShell)

From the repository root, run:

```powershell
.\deploy\deploy-local.ps1
```

The launcher prepares a private `.env` when needed, builds the local image, starts the Compose services, waits for health checks and prints the console URL. Open the URL printed by the script.

### Linux / Ubuntu / WSL

From the repository root:

```bash
python3 scripts/ops/bootstrap.py
sh deploy/build.sh
docker compose up -d --no-build --wait
```

The bootstrap script generates deployment credentials and refuses to overwrite an existing `.env`. Skip it if credentials have already been created.

Create initial console accounts:

```bash
python3 scripts/ops/console-account.py admin admin
python3 scripts/ops/console-account.py analyst1 analyst
```

Each command prompts for a password. Use unique usernames for additional analysts.

Open **http://localhost:8080** from the Linux host. On Windows, use the WSL interface URL printed by the launcher.

To stop the stack while preserving its database volume:

```bash
docker compose down
```

Keep `.env` and all deployment secrets private. They must never be committed to Git.

## Try the workflow

1. Sign in with a configured account.
2. Select **Ingest event** and submit the synthetic phishing example.
3. Open the resulting case and review its evidence.
4. Record an investigation rationale and approve or reject the proposed action.
5. Review the dispatch result, then continue through remediation, recovery, findings and case closure.
6. Download the case report.

The default simulation mode records simulated dispatches and does not make changes in external provider environments.

## Integrations

NexSentra includes integration paths for:

- **Security telemetry:** Wazuh webhook, CEF, Microsoft 365 audit, Microsoft Graph alerts and Entra sign-ins.
- **Cloud activity:** AWS CloudTrail sign-in events and supported cloud audit records.
- **Threat intelligence:** asset inventory, indicator lists, MISP events and STIX 2.1 bundles.
- **Response and enrichment:** configurable context and response adapters, including optional Defender for Endpoint and Entra response pilots.
- **Collaboration and ticketing:** Slack interactive reviews, Microsoft Teams notifications and Jira Cloud synchronization.

Integrations are opt-in and require customer-managed credentials, permissions and configuration. Refer to the integration guides before enabling live data collection or response.

## Security and deployment notes

- External response is simulated by default; live dispatch requires explicit configuration.
- Analyst decisions and sensitive response actions are subject to role-based approval gates.
- Password sessions use HttpOnly cookies and expire after 15 minutes. OIDC can be configured for enterprise sign-in.
- The case journal and evidence use PostgreSQL triggers to reject updates, deletes and truncation. Database administrators can remove these protections; maintain independent protected archives.
- Keep secrets in protected runtime configuration, restrict access to raw evidence and use HTTPS with a trusted reverse proxy for remote access.
- Use a separate installation per organization. NexSentra's deployment does not establish tenant isolation.
- A successful local deployment or staging check is not proof of production readiness. Review the security, backup, identity, integration and recovery requirements before production use.

## Repository structure

| Path | Purpose |
|---|---|
| `backend/` | API, data models and database migrations |
| `frontend/` | React console |
| `configs/` | Prometheus rules and proxy configuration |
| `deploy/` | Launchers, Compose overlays and PostgreSQL setup |
| `scripts/ops/` | Credential bootstrap, account and archive operations |
| `scripts/quality/` | Validation, staging, monitoring and recovery drills |
| `docs/` | Project, operator, security and integration documentation |

## Documentation

For detailed setup, configuration and operational procedures, see:

- [Project report](docs/Project-Report.md)
- [Event intake and investigation](docs/Event-intake.md)
- [Security review](docs/Security-Review.md)
- [Local acceptance results](docs/Acceptance.md)
- [Manual response guide](docs/Manual-response.pdf)
- [Microsoft 365 audit collection](docs/Microsoft365.md)
- [Microsoft Graph and response configuration](docs/Defender.md)
- [Entra session revocation](docs/Entra.md)
- [Backup and audit retention](docs/Retention.md)
- [PostgreSQL continuity](docs/PostgreSQL.md)
- [Delivery workflow](.github/workflows/delivery.yml)

## Project status

NexSentra includes local deployment, staging and release verification workflows, but some enterprise capabilities still require environment-specific implementation and validation. These include broader vendor response adapters, tenant isolation, independent immutable storage, full high-availability failover and managed machine-learning correlation. See the project and security documentation for scope and limitations.

---

<p align="center">
  <b>NexSentra</b><br>
  Security Operations • Investigation • Response
</p>
