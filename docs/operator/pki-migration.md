# Business PKI migration checklist

Run this rehearsal on a disposable deployment before requesting a separate
production change. The [runbook](runbook.md) covers setup, custody and backup.
The [path inventory](issuance-paths.md) defines each service's policy.

| Gate | Required evidence | Stop or recovery action |
| --- | --- | --- |
| Before staging | Legacy leaf inventory and deadlines, backup restoration, known Web recovery, isolated signer restore, single Core release | Stop the rehearsal if recovery or ownership is uncertain |
| Staging | Stable old issuers, no candidate in default CA lists, independently verified candidate PEM, deployment preflight required | Cancel the pending request and preserve legacy trust |
| Overlap | Both trust anchors on each test consumer, verified old client and server handshakes, separate Client Auth and Web CA | Restore the previous trust files while legacy issuance remains active |
| Activation | Record environment, root, intermediate, expiry, CRL, policy revision and preview digest. Recheck runtime, proxy and external files separately | On a conflict repeat the inventory. After confirmation use Stop, never an old release |
| Runtime | Install a new leaf plus intermediate chain and the matching server key, restart listeners, verify hostnames, old and new test Agent connections | Retain overlap trust. Restore a still-valid server chain if needed |
| Agent and App | Old Agent cross-issuer renewal rejected, new enrollment succeeds, App bootstrap and renewal return the correct chain | Re-enroll Agents in batches. Do not weaken issuer matching |
| Rotation | A second activation supersedes the first. Valid old leaf verification continues. Stale selection fails | Stop, preview a still-trusted intermediate with a usable key and reactivate explicitly |
| Revocation | Higher CRL imported, revoked chain rejected, halted issuer cannot sign or renew. Verify existing sockets separately | Distribute revocations, rotate listeners, reconnect clients and replace revoked credentials |
| Retirement | Inventory contains no remaining consumers of an old chain | Remove trust only under separate approval. Plan historical online-key backup retention independently |

Upgrade the Agent verifier before distributing overlap bundles. Earlier Agents
can interpret a concatenation of independent chains as a single invalid path.
Update the persisted ca-chain.pem, reload trust and verify actual App connections
to each Agent. Remove revoked intermediates from local bundles and test rejection
again. Offline Agents cannot observe a Core database change until refreshed.

The impact preview counts unexpired and unrevoked persisted certificates by
issuer and type and reports the earliest expiration. Server certificates
delivered directly for installation, pending external work, device-local trust
and live sockets require a separate inventory. The preview cannot prove that
trust distribution has occurred. Record each deployed file's checksum, consumer,
date and outcome without including any private material.

After restoring an old PostgreSQL snapshot, start isolated with the independent
deployment witness mounted. Verify that stale state blocks requests before
allowing any traffic. Test a rollback release with the same supervisor check.
Do not route traffic to mixed binaries. Existing administrator and client-auth
recovery authorities must remain reachable through their own paths.
