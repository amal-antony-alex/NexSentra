# Defender for Endpoint pilot

The read-only Graph collector and the optional response worker have independent credentials. No Microsoft account is bundled. The standard Compose file does not enable this driver. Only use a dedicated pilot tenant, restricted device scope and approved change window until the entire flow has been validated. No real endpoint was used during local development.

## Scope and approval

The optional deploy/compose/compose.defender.yml overlay targets one explicitly authorized managed device per case. An alert must originate from the configured automation principal, use source defender_xdr, identify the configured tenant and match an individually listed 40-character lowercase hexadecimal MDE device ID. Only new or in-progress malware and ransomware events qualify. The Graph collector maps those event types only when there is one unambiguous device. Protect the collector key as a trusted data source. Do not share it with manual forwarders.

This path narrows the plan to endpoint isolation. It does not revoke sessions or change firewall rules. Other incident types use their regular policies. Keep RESPONSE_URL unset during the pilot to keep other cases in simulation. The console labels each case with its plan and mode. Live native cases require CISO approval for both isolation and recovery. Do not enable Slack actions for a pilot requiring in-console identity verification.

## Configuration

Use a distinct application with only the permissions required by [machine isolation](https://learn.microsoft.com/en-us/defender-endpoint/api/isolate-machine), [release](https://learn.microsoft.com/en-us/defender-endpoint/api/unisolate-machine) and [machine action lookup](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machineaction-object). Review the breadth of the lookup permission with the tenant administrator. Enforce tenant-side access restrictions independently of the local allowlist. The response secret is supplied only to the worker.

Supply MDE_TENANT_ID as a canonical UUID matching GRAPH_TENANT_ID. Set MDE_COLLECTOR_ACTOR to the exact name of the dedicated automation key, MDE_DEVICE_IDS to a comma-separated list of authorized device IDs, and MDE_CLIENT_ID and MDE_CLIENT_SECRET to the response workload credentials. The default token resource is https://api.security.microsoft.com. The legacy securitycenter audience is also supported for tenants that require it. Never store secrets in Git. The deployment must explicitly include deploy/compose/compose.graph.yml and deploy/compose/compose.defender.yml alongside docker-compose.yml and set MDE_ENABLED=true to enable native action selection. Previously simulated plans stay simulated.

## Lifecycle and reconciliation

The worker stores an append-only dispatch reservation before a vendor POST. A successful POST starts polling. Only a matching [machine action](https://learn.microsoft.com/en-us/defender-endpoint/api/machineaction) with the approved operation, device ID, action ID, request marker and Succeeded status completes a job. The poll interval is 30 seconds with a 120-attempt limit. A network error or unknown response can leave a request unconfirmed. Do not assume the device is isolated or released.

If an action was submitted but the local receipt was lost, consult the Defender action history and verify the comment against the case and request marker. A CISO can supply the matching machine action UUID on the failed case and resume polling. This does not issue another POST. If the vendor has no record, leave the request failed, investigate and resolve through the incident process. A reservation is never removed to force an automatic resend.

For recovery, record remediation findings, wait out the 72-hour monitoring period and check the device and any other active isolation requirements before CISO approval. The worker requires the recorded successful containment action. Do not release a device that is still subject to a separate incident or manual isolation. For outages use the manual runbook and reconcile provider history before restarting workers.
