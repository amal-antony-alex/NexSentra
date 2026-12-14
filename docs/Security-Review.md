# NexSentra security review

Review date: 2026-12-14

## Final local review after password sign-in and demo import

The main installation uses schema security_v14. All three console users, 18 incidents, 22 alerts and 24 demo events were present after deployment. Live integrations were disabled. The following evidence applies to this version.

| Control | Result and limits |
| --- | --- |
| Authentication | The lab middleware denied anonymous requests for 111 protected method and path combinations including aliases. The public surface includes the UI, static assets, health and readiness, authentication, and the signed Slack callback. No implicit development administrator remains. |
| Database row policies | PostgreSQL RLS is enabled for console_accounts and login_sessions. Runtime queries use transaction-local account, session or admin context. The database owner is privileged. Shared incident tables remain single-organization. Case assignment is a work queue, not an access boundary. |
| ID-based access and admin APIs | Restricted raw case, alert, incident and execution routes to operational roles. Verified viewer denials and analyst denial on admin changes in the isolated lab. This is not proof of every possible record-level permission. |
| Input, queries and uploads | Reviewed ORM filters and bound queries. Browser snapshot imports require JSON and the API enforces media type, size, admin role and schema. The server receives parsed JSON rather than storing file uploads. Validation errors omit submitted values. Raw evidence is preserved. |
| Password and administration | Lab checks cover origin enforcement, login, session revocation, disable, enable, logout and three audit entries. Account changes write to account_audit in the same transaction. Runtime roles cannot modify existing entries. |
| Throttling | Per process, per minute, 20 sign-in requests per source, 60 rejected API credentials per source, and 600 console calls per principal. Place shared quotas at the gateway for ingestion, public endpoints and multiple replicas. |
| Webhooks | Slack checks signed bytes, freshness and reviewer scope. Wazuh requires bearer authentication, timestamp, signed body and an event ID. Signed replay deduplicated in the lab. The signing secret is installation-specific. See README for forwarder changes. |
| Browser and transport | Production debug and API docs are off. CORS defaults to same origin. Exact HTTPS origins are configurable. Security headers cover success and common error responses. HSTS is emitted for an HTTPS console origin. The current WSL demo is still HTTP. |
| Archive | Export excludes session and password rows. All four S3 public access blocks are required before upload. Storage responses were simulated. No live bucket was inspected. |
| Dependencies | Fresh npm audit and pip-audit of 31 locked Python dependencies reported no known advisories. The Docker UI build and ESLint passed. This does not cover operating-system advisories. |
| External checks | Claude was unavailable, so no independent Claude review was performed. No CAPTCHA provider was configured. The private demo has a login form and no public registration. Before public exposure use an identity provider with MFA and a bot challenge or an equivalent gateway. |

### HTTPS deployment

The example [Caddy configuration](../deploy/Caddyfile) is for a host with a DNS name and certificate access. It was not activated on this private WSL address. Set NEXSENTRA_DOMAIN in Caddy and CONSOLE_URL to the corresponding HTTPS origin in Compose. Bind the API to loopback, restrict direct access, and check the certificate, redirects and HSTS from a separate client. Do not use the private Windows demo launcher for public deployment. Replace demo credentials before any remote deployment.

Run python3 scripts/quality/password-check.py with COMPOSE_PROJECT_NAME=nexsentra-lab, COMPOSE_ENV_FILES=.lab.env and NEXSENTRA_PORT=18081 on the isolated Docker host after scripts/quality/verify.sh. It creates and removes a disposable analyst and retains the administrative audit history.

## Earlier review and operational drills

This review covers the repository, its Docker Compose deployment, Python and npm dependency manifests, the running isolated lab stack, and the delivery workflow. It does not certify a production installation or a security standard. The attached security checklist also covers technologies and services this project does not use; those checks are marked not applicable or external below.

The application changes and checks in this review address dependency advisories, response hardening, request size, brute-force throttling, production CORS, and accidental secret/config exposure. The isolated Docker build and the full verification suite passed, including the targeted HTTP checks. The upgrade, staging load, monitoring, replica failover/promotion, restore, and release-integrity drills also passed.

## Controls verified

| Area | Status | Evidence |
| --- | --- | --- |
| Python dependency advisories | Pass | `pip-audit` reported no known vulnerabilities for `backend/constraints.txt` in the app image. |
| npm dependency advisories | Pass | Full `npm audit` reported zero advisories after updating lockfile resolutions. The repeat audit also returned zero advisories. Delivery CI runs `npm audit --audit-level=high`. |
| UI build and lint | Pass in Linux container | The production Vite build and ESLint lint passed in prior verification. The Windows-local build cannot load the platform-specific Rolldown native package; container builds use `npm ci` and succeeded. |
| Container posture | Pass by configuration | Pinned base image digests, non-root runtime, read-only root filesystem, dropped capabilities, `no-new-privileges`, internal-only database port, and separate runtime DB role. |
| Authentication and authorization | Pass by code review and existing integration checks | Production requires API principals and supports local accounts or OIDC; OIDC uses secure issuer/origin validation, PKCE/state/nonce, signed token validation, short secure HttpOnly cookies, session revocation and browser-origin checks. Route and role checks are exercised by project checks. |
| CORS and browser response controls | Pass | Production CORS rejects wildcard, non-HTTPS, credentialed, or non-origin values. Targeted HTTP check covered CSP, no-store, frame/content-type/referrer/permissions headers on success, 401 and 404, and rejected an untrusted origin. |
| Authentication throttling | Pass, single process | Targeted HTTP check verified failed API authentication returns 429 with `Retry-After` and security headers. Sign-in endpoints have a separate limit. |
| Request body size | Pass | Targeted HTTP check verified bodies larger than 1 MiB receive 413 with security headers. Invalid and duplicate Content-Length values are rejected in middleware. |
| Sensitive file and source-map exposure | Pass | Authorized checks found `.env`, `.git/config`, the local DB dump and production source-map paths unavailable; the public build contains no `.map` files. Secret-bearing local files are ignored by Git. |
| Delivery workflow | Configured | CI includes dependency auditing, Trivy CRITICAL/HIGH image scanning, SBOM generation, staged verification, artifact digest checks, and optional attestations. These hosted GitHub jobs and repository protections were not run or inspected as part of this local review. |

## Findings fixed

- Updated 15 frontend package resolutions to remove known npm advisories and added a high-severity dependency audit gate to delivery CI.
- Added consistent cache, request ID, content-type, frame, referrer, permissions, and production CSP headers, including for authentication, authorization, and rate-limit denials.
- Rejected unsafe production CORS origins and limited request bodies to 1 MiB before framework parsing.
- Added bounded, per-process throttling for failed API authentication and OIDC login/callback attempts.
- Expanded ignore rules for environment variants, secret directories, certificates, private keys, database files, and generated archives.
- Fixed the CSRF denial response path so it receives the same security headers as other denials.

## Deployment actions required

These controls depend on the environment and cannot be completed by repository changes alone:

- Terminate TLS at a trusted reverse proxy, set HSTS there, restrict ingress, enforce distributed rate limits, and define request and connection timeouts. App throttles are per process and reset at restart; use gateway throttling when running multiple replicas.
- Use a production OIDC provider and verify tenant-specific issuer, audience, role mapping, MFA policy, callback registration, session revocation process and account lifecycle. Local API keys are suitable for the included demonstration but should be replaced with individually managed identities for team operation.
- Enable encrypted database transport and storage, protected independent backups, tested restore, audit retention, and access monitoring. Database triggers provide tamper resistance against ordinary app roles, not against a database administrator.
- Restrict and monitor integration credentials and outbound destinations. The app should run with only explicitly approved provider endpoints and least-privilege vendor scopes.
- Configure protected branches/tags, reviewer requirements, GitHub environments, secret scanning and deployment approvals in the repository host. They are outside this checkout.
- Review provider schemas, tenant consent, data residency, retention and legal requirements before enabling live Microsoft, cloud, Slack, ticketing, threat-intelligence, or response integrations.

## Not verified or not applicable

- A Gitleaks container scan was not run: the available container approach required mounting the whole project, which contains local environment secrets and a database dump. Automatic review rejected that exposure. Local redacted credential-pattern and Git-history path checks were used instead and did not flag a known credential. Run an approved scanner through CI or against a sanitized export when available.
- The hosted Trivy scan, SBOM artifact, attestation, production deployment job and repository branch protections were not executed or independently inspected locally.
- Multi-process/distributed load, external penetration testing, fuzzing, SAST, DAST, real OIDC tenant enforcement, live connector credentials, backup encryption, production TLS/HSTS, gateway policies and disaster recovery belong to the deployment acceptance process.
- GraphQL, LDAP, Kubernetes, mobile clients and AI model/plugin security checks do not apply to the current implementation. Reassess if those components are added.
