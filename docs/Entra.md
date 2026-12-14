# Microsoft Entra session revocation

NexSentra includes an optional native Microsoft Graph action to revoke sign-in sessions for a specific Entra member account. It is disabled unless the `deploy/compose/compose.entra.yml` overlay is selected and `ENTRA_ENABLED=true`. The default stack makes no Entra response calls. This is a narrow identity response pilot, not an account-disable feature.

## Configuration

Use one tenant per installation. Enable the existing Graph sign-in collector and configure the response overlay with:

- `ENTRA_TENANT_ID`: the tenant UUID.
- `ENTRA_USER_IDS`: comma-separated, explicitly approved user object UUIDs. Keep the list small and review changes.
- `ENTRA_COLLECTOR_ACTOR`: the exact automation principal name used by the trusted Graph collector.
- `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET`: a separate confidential application credential for response. Store the secret in the deployment secret manager; do not copy it into source control or a shared shell history.
- `ENTRA_ENABLED=true`: enables policy selection only for successful, high-risk Entra sign-ins from the configured collector and exact allowlist.

Start with `docker compose -f docker-compose.yml -f deploy/compose/compose.graph.yml -f deploy/compose/compose.entra.yml config --quiet` and inspect the rendered environment before deployment. Grant the response application the Microsoft Graph application permission `User.RevokeSessions.All` and obtain tenant administrator consent. The API and collector do not receive the response application's client secret; only the worker does.

## Approval and execution

A matching sign-in creates a case requiring a CISO decision. Automation cannot approve its own action. After approval, the worker commits a durable immutable reservation, calls `POST /users/{id}/revokeSignInSessions` once, and records Graph's positive acknowledgement in a separate immutable record. It then polls `signInSessionsValidFromDateTime` until Graph reflects the change. A timestamp by itself is not treated as proof of this request. If submission or acknowledgement is ambiguous, later attempts do not repeat the write or claim success; an administrator must reconcile Entra audit evidence and, if needed, create a separately reviewed request.

Revoking sessions invalidates refresh tokens and browser session cookies; it does not disable the account. Microsoft notes that propagation can take several minutes. The user will need to authenticate again. Recovery in NexSentra records that the session remains revoked and requests user sign-in; it does not attempt to restore prior sessions. External users and guest accounts are not eligible for this adapter. Review Microsoft's current [revokeSignInSessions API](https://learn.microsoft.com/en-us/graph/api/user-revokesigninsessions?view=graph-rest-1.0) and [permission requirements](https://learn.microsoft.com/en-us/graph/permissions-reference#userrevokesessionsall) before enabling.

Test against a dedicated non-production tenant with a single test user. Verify consent, collector actor identity, exact object IDs, audit events, propagation time, downstream sign-in behavior, and incident escalation. The repository's Entra checks mock Graph and do not validate a real tenant, licensing, organizational approval, or production identity policy.
