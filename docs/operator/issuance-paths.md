# Business certificate issuance and cutover

SecretHub Core chooses the business issuer inside the transaction that signs
the certificate. The source of truth is row 1 of `pki_issuance_policy`.
The policy applies to management APIs, LiveView, enrollment, renewal, and
in-process callers. An external root contributes public material only. Its key
stays offline.

| Mode | New signatures | Public trust |
| --- | --- | --- |
| `legacy` | Existing selectors, including existing bootstrap behavior | Existing business CAs |
| `staging` | Same as legacy | Candidates remain isolated, even after the signed response is imported |
| `external_required` | Only the activated intermediate | Existing legacy trust plus validated active and superseded external chains |

`SecretHub.Core.PKI.IssuancePolicy` takes a PostgreSQL `FOR SHARE` lock through
signing and the enclosing transaction. Writers that also change authorization
state take the global authorization lock first. Activation, rotation, stop and
CRL import take the policy row for update. This serializes an in-flight
signature with the selected revision. A prior UI selection does not grant
permission to use a stale CA.

A missing or incompatible policy, a deployment checkpoint conflict or a stop
blocks issuance. In `external_required`, a disabled feature, wrong environment,
sealed Vault, missing or mismatched intermediate key, invalid chain, stale CRL
or revoked issuer also blocks issuance. Correct the failed condition and
review the current policy. Disabling configuration cannot restore legacy
issuance. Keep older binaries out of service after cutover.

## Call paths

| Entry | Core operation | Behavior after activation |
| --- | --- | --- |
| Agent approval in Web or the operator console | `RootCA.active_ca/0`, `Issuer.active_signing_ca/0` | Resolve the selected intermediate. Submission checks the policy again. |
| Agent SSH proof and CSR submission | `Agents.Enrollment` → `Issuer.issue_agent_certificate_from_csr/3` | The host-bound client leaf, enrollment status and Agent binding commit together. |
| Runtime Agent renewal and mTLS join | `Agents.CertificateRenewal` → `Issuer` | The existing issuer ID must match. A pending replacement cannot cross a rotation. Re-enroll the Agent. |
| In-process Agent provisioning | `Agents` → `CA.issue_agent_certificate/2` | Uses the selected intermediate. Self-signing is unavailable. |
| App bootstrap and proof-based renewal | `AppCertificates` → `CA.issue_canonical_app_certificate/2` | Signs using the selected intermediate, retaining the canonical App identity rules. Idempotent replay returns the issued leaf's original trusted chain. |
| Runtime TLS issuance or renewal, development endpoint setup | `RuntimeServerCertificateController`, `AgentEndpointManager` → `Issuer.issue_server_certificate/2` | The server PEM contains leaf then intermediate. The issuance response contains the new server key only. |
| `/v1/pki/sign-request` and the generic LiveView action | `CA.sign_csr/4` | Requires the exact active intermediate ID. Only Agent or admin client leaves are allowed. Core fixes the extensions. App identities require their own flow. |
| Root and intermediate generation from Web or Core | `CA.generate_root_ca/3`, `CA.generate_intermediate_ca/4` | Blocked, including attempts to specify an old signing CA. Generic deletion and revocation cannot change activated external CAs. |

The in-process provisioning path does not enroll an Agent-held private key.
Use the host-bound CSR flow to establish an actual runtime mTLS identity.

The dedicated Client Auth authority and CRLs, public trust bundles, ACME,
OpenVPN and externally managed CA workflows retain their own keys and policies.
None serves as a fallback business signer. New business signing paths and jobs
must enter through the same Core operations.

## Verification and deployment

An issuance stop leaves valid chains available for authentication. The
external issuer's root CRL and chain are checked when resolving a published
chain or verifying an enrolled Agent or App principal. Superseded intermediates
remain available for their existing leaves while trusted. Renew the root CRL
before its next update. An expired or invalid CRL can deny existing clients.
A CRL change in Core cannot replace trust files on already deployed endpoints.

1. Inventory outstanding leaf counts, issuer IDs, expiration dates and runtime
   endpoints. Verify the offline root fingerprint and candidate chain out of
   band. Confirm that the deployment witness is shared across Core nodes and
   protected separately from database backups.
2. Stage the new public trust alongside required legacy trust on the listener
   and test Agents. Verify the full candidate chain on a test endpoint before
   approving its activation. Keep current trust in place during the transition.
3. Activate the reviewed candidate. Test a new Agent, App bootstrap and renewal.
   Re-enroll existing Agents in batches. Their ordinary renewal must reject an
   issuer change.
4. Follow the [runtime TLS procedure](../deployment/runtime-server-certificate.md)
   to issue and install the server chain and matching leaf key. Deploy the
   reviewed overlap bundle for client verification. Restart the listener and
   verify hostname checks, the presented intermediate, and mTLS reconnection
   from old and new Agents.
5. Monitor issuance, renewal errors, CRL freshness and remaining old identities.
   Retire old trust explicitly once no dependent client or server remains.
   Database activation alone neither rewrites deployment files nor restarts
   listeners.
