# Agent identity recovery

Use this procedure after an interrupted enrollment, a failed certificate handover or an outage. The [deployment guide](../deployment/agent-deployment-guide.md#agent-mtls-certificate-rotation) describes the supported early rotation trigger.

## Check the state before restarting

Confirm the configured `state_dir` points to the intended persistent volume. An empty replacement mount looks like a first boot. Only one Agent should write to the volume. If the volume is missing, stop the service and restore the mount before proceeding.

Run the release preflight under the Agent service UID with its usual configuration and mounts.

```sh
/app/bin/secrethub_agent eval 'SecretHub.Agent.Preflight.run()'
```

The output contains check results only. The identity check runs locally. A passing result can mean either an empty identity directory or a locally usable identity. Verify the expected state separately.

| Observed state | Startup behavior | Operator action |
| --- | --- | --- |
| All five identity files and all enrollment and renewal markers absent | Eligible for enrollment | Verify this is a new Agent. Check the SSH host fingerprint before approval. |
| Complete identity and valid `pending.json` | Reconnects with the issued certificate and retries finalization after Core accepts it | Check Core availability and the enrollment status. Preserve the pending token. |
| Complete identity and valid renewal journal | Resumes the saved request or tries the staged key and certificate | Restore Core connectivity and unseal the signing service. Leave the journal in place. |
| Expired staged leaf with usable original | Tries the original certificate against Core | Confirm which leaf Core still authorizes. Local validity alone cannot establish this. |
| Partial state, invalid TLS material, inconsistent metadata or orphaned markers | Refuses startup and retains the files | Preserve the volume for investigation and recover a consistent identity. |
| Expired identity with no usable replacement | Refuses startup | Check clock synchronization. Arrange operator-approved re-enrollment if expired. |

## Restore a consistent identity

1. Stop the Agent. Keep a restricted snapshot of the entire state volume, including pending audit records. Never export the token, key, journal or full state directory with diagnostic logs.
2. Verify the Agent service UID can read the directory with mode `0700`. The five required files are `agent-cert.pem`, `agent-key.pem`, `ca-chain.pem`, `connect-info.json` and `identity.json`. These must be regular files. The private key, `pending.json` and `agent-certificate-renewal.json` require mode `0600` when present.
3. If files were lost, recover a matching set for the same Agent from a known-good snapshot. Confirm the certificate is still authorized by Core. Preserve the latest audit records and authentication floor. Avoid mixing keys, certificates or renewal journals from different snapshots.
4. Repeat preflight. Start the Agent and verify the same Agent ID, an advancing heartbeat and an authorized test read. Check that pending finalization or renewal completes and that no additional enrollment was created.
5. If Core has revoked the last usable certificate or a consistent identity cannot be recovered, keep the original volume isolated. Follow the approved enrollment procedure with a separate state directory and reconcile the old enrollment and outstanding audit records.

## Rehearse in isolation

Use a disposable Core and Agent pair. Record the Agent ID, enrollment count and public leaf fingerprint. Interrupt Core, confirm that protected reads fail, restore and unseal Core, then confirm the same Agent resumes reads. Trigger an early rotation and wait for the journal and trigger to disappear. Confirm that the public key and fingerprint changed, the old leaf was revoked and the enrollment count stayed constant. Restart the Agent and repeat the read.

To test refusal, stop the disposable Agent and clone its volume. Remove one required file **only from the isolated clone**. Run preflight on the clone with networking disabled. Require a failing identity check and unchanged remaining files. Restore the original mount and verify that the same approved Agent reconnects.
