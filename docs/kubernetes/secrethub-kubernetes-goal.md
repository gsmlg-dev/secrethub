# Codex Goal: Implement SecretHub Kubernetes CSI Delivery, Phase 1

**Date:** 2026-12-01  
**Repository:** https://github.com/gsmlg-dev/secrethub  
**Reviewed baseline:** `ac4980c0d4e74cb416c8d49ca474800d24b1fac8`  
**Companion contract:** [SecretHub Kubernetes Design](secrethub-kubernetes-design.md)

The checkout matched the reviewed baseline at the start of implementation. See the [verification record](verification.md) for implementation decisions and the results of all 13 release acceptance gates.

## Agent skills

- [Agent Note](app://asdk_app_6a5d80337f3c81918ee11e45e8cf72ce): use the explicitly selected connection for relevant project knowledge only after resolving an exact configured project scope. Do not infer a label from the repository name. Missing scope must not block implementation or trigger guessed note writes.
- [GitHub](app://connector_76869538009648d5b282a4bb21c3d157): inspect the repository and relevant history through the selected connection; preserve source provenance and the user's publication boundaries.
- Read repository `AGENTS.md`, `docs/agents/domain.md`, `docs/agents/issue-tracker.md`, and applicable ADRs before implementation. Follow the domain instructions for optional context files. Discover and use applicable installed Elixir, OTP, Phoenix, Ecto, NixOS, testing, and verification skills; do not invent skill names or filesystem locations.

## Mission and authority

Implement the companion design through working source, meaningful tests, packaging, and operator documentation. This is an implementation handoff, not a request for another research plan. Complete the supported Phase 1 path: an existing host SecretHub Agent serves a Kubernetes Secrets Store CSI provider; Core remains the authoritative secret store; authorized Linux Pods receive read-only files without application secret payloads entering Kubernetes storage.

At the start, place both supplied documents in `docs/kubernetes/` as `secrethub-kubernetes-design.md` and `secrethub-kubernetes-goal.md`. Reconcile the checked-out revision against the reviewed baseline and record relevant differences. Preserve unrelated work. Treat the companion design as the detailed contract; surface a concrete conflict with repository policy instead of silently weakening either boundary.

Source changes, local builds, disposable databases, and isolated test clusters are authorized. Do not publish a release, push changes, deploy to production, rotate existing production credentials, or apply migrations to an existing service. Do not post issues, comments, or messages merely to report progress. Provide migrations and rollout instructions for later operator execution.

## Fixed scope

- Support the **host NixOS/systemd Agent** first. Keep its existing DynamicUser service identity. Do not replace it with an Agent DaemonSet or run the Agent as root.
- Integrate upstream Secrets Store CSI Driver **v1.6.2**, commit `10cd116be04e012b283c0811618b182b20741e89`. Use its provider gRPC contract; do not implement another CSI driver.
- Serve `/run/secrethub-csi-providers/secrethub.sock` from the Agent. Mount only that dedicated directory into the privileged upstream driver. Keep the original `agent.sock`, its private `0700` parent, and existing local/SSH sockets isolated.
- The Agent verifies Kubernetes identity. Core has no Kubernetes API client and receives no raw service-account JWT.
- Add capability `kubernetes_read_v1`, runtime event `secret:read_workload`, and a distinct typed workload principal. Core authorizes the intersection of the authenticated Agent policy and operator-defined workload policy.
- Phase 1 has **no workload secret-value cache and no `known_revision` optimization**. Every provider invocation performs fresh Kubernetes verification and a fresh authorized Core read. Preserve existing caches for other Agent consumers.
- CSI only retrieves committed data. Reuse existing host publication and its CAS/`UNCONFIRMED` semantics separately; never publish from Mount or rotation.
- Exclude ESO, native Kubernetes Secret sync, KMS integration, dynamic credentials, Windows, offline cache, full management UI, and universal `secretKeyRef` compatibility.

## Required implementation stages

### 1. Establish contracts and failing boundary tests

Inspect existing Agent enrollment/mTLS, `AgentSecretWrites`, `StaticSecretWrites`, typed runtime authorization, audit journal/ingestion/projection, launch features, and Nix module tests. Reuse those mechanisms at their intended boundaries. Do not route workload requests through owner-only `get_secret`, legacy AppRole access, or the Human facade.

Define strict request/response types, size/count limits, safe output filenames, fixed error vocabulary, and cancellation budgets. Check the pinned upstream protobuf, token transport, driver configuration, and rotation behavior before generating bindings. Carry only allowed driver metadata and reference parameters; reject ambiguous duplicates and unknown application parameters. Start with at most 16 concurrent Mount handlers per node and a 30-second overall deadline, with shorter downstream deadlines.

Write meaningful failure tests before implementing each sensitive boundary: forged workload metadata, stale identities, unsupported capability, policy denial, audit failure, invalid filenames, and incomplete multi-object retrieval. Do not create tests that merely duplicate function bodies.

### 2. Implement Agent-side Kubernetes verification

Load a separate operator-provisioned Kubernetes reviewer client certificate, private key, and CA from runtime files supplied through systemd `LoadCredential`. These are infrastructure credentials, not application secret payloads. Never use an administrator kubeconfig, kubelet credentials, a Kubernetes Secret, a Nix-store secret, or arbitrary kubeconfig `exec` plugins. Do not derive API endpoints or trust roots from a Pod, SPC, or untrusted JWT claim.

Use the configured cluster endpoint and CA with server verification, bounded requests, and the narrowly authorized reviewer identity. Implement TokenReview plus live GET checks for Pod, Node, ServiceAccount, and SecretProviderClass. Match the token audience, authenticated SA identity and UID, bound Pod UID, namespace, live Pod service account, and scheduled Node against the registered host Agent binding. Same names with new UIDs are different identities. Reject terminating/deleted or inconsistent resources according to the design.

Validate that the requesting Pod actually references the selected namespaced SPC. Every matching CSI volume reference must be read-only and free of `nodePublishSecretRef`; reject mixed references rather than accepting the first valid one. Reject forbidden `secretObjects`, inline credentials, and unsupported parameter forms at the specified enforcement layers. Account for the pinned driver's reserved projected-token transport; do not mistake kubelet-provided tokens for an arbitrary static Secret payload.

Keep tokens transient and local to verification. Never forward them to Core, persist them in the audit WAL, or include them in exceptions, metrics, Events, or logs. Produce the design's bounded Agent attestation for the verified workload, with a request-local lifetime of at most 30 seconds and no later than token expiry. Core rejects expired or excessively future-dated assertions using the documented clock-skew allowance. Do not add a positive identity cache or reusable workload session. A failed verification cannot fall back to a broader Agent identity or cached plaintext.

### 3. Implement Core bindings, authorization, and audit v3

Add operator-managed cluster, Node/Agent, and workload bindings through the minimal configuration/service interface in the design. Preserve machine identity and the Caddy management boundary; do not add Core user accounts or management login.

For `secret:read_workload`, derive the Agent from the trusted mTLS runtime socket. Validate its current certificate/state, the registered cluster/Node binding, the exact workload attestation contract, and the active workload binding. Enforce both policies for every requested path. A selector of fields is a projection of a path-authorized object, not an independent field ACL. Do not manufacture an existing application ID for Kubernetes workloads.

Return complete values only after successful authorization, Vault readiness, and checked durable audit persistence. Fetch current material for every call; do not return `not_modified` or use the ordinary Agent value cache for this path. Group multiple field selections from one source object into one source read so they share a generation.

Implement audit schema **v3 exactly as specified in the design**, including its explicit field names, bounds, vocabulary, identity attribution, and compatibility rules. Preserve v1/v2 validation and canonical signing semantics. Extend journal validation, batching, ingestion, query projections, and migration coverage together. Keep workload identity distinct from certificate-verified application identity and accurately label Agent-attested Kubernetes verification. No generic metadata map, raw request, token, exception text, or secret-derived hash belongs in evidence.

Give each distinct source path a separate journal reservation, request ID and attempt ID. Correlate them with an Agent-generated Mount UUID in `client_correlation_id`. Reserve all paths before fetching values. Do not mark a Core read as delivered before the entire projection reaches an observable transport-send boundary; record `projection_aborted` for read paths whose overall Mount fails, and release unused reservations. Test a three-source request failing at its second source without reading the third or producing false contradiction/delivery evidence.

Negotiate support before accepting workload delivery; `kubernetes_read_v1` includes the promise of v3 ingestion over the existing audit transport. Mixed-version peers must reject the new flow explicitly without falling back or breaking existing reads. Follow the design's additive migration and Core-before-Agent rollout order. Drain/acknowledge v3 journal entries before a Core downgrade that loses v3 support; never discard or repeatedly inject incompatible evidence into an old peer. Database migrations must be tested on disposable databases, including rollback or documented irreversible boundaries.

### 4. Implement the provider and file contract

Implement the upstream provider Version and Mount RPCs over the dedicated Unix socket. Pin generated bindings/dependencies to the selected protocol and preserve licensing. Prove Elixir gRPC/UDS interoperability in the assembled release early. If supported interfaces cannot provide it, follow the design's evidence-based, narrowly scoped Agent-supervised transport adapter fallback; keep domain logic in Agent. Keep bounded concurrency, request cancellation, and restart behavior.

Implement the exact projection contract: string parameter `formatVersion` equal to `"1"`, an `objects` JSON-array parameter, one canonical source `path` per object, and explicit output files. Text selects one `field`; JSON selects a nonempty `fields` list. Preserve text bytes without adding newlines and serialize selected JSON deterministically. No templates, automatic base64 decoding, historical mounts, or arbitrary expressions.

Enforce the design's limits: 16 source paths, 64 files, 256 KiB total contents, 1 MiB encoded response, 128 KiB input JSON, 16 KiB per token, and 240 UTF-8 bytes per output path. Keep Core's existing per-value limits. Reject duplicate JSON keys/source definitions, file/directory prefix collisions, and conflicting reserved-token copies. Accept `MountRequest.secrets` JSON `null`, `{}`, or only the supported reserved token key; reject other credentials. Return object ID `static:<canonical-path>` once per source, with both secret version and monotonic path revision in its deterministic version string.

For each Mount, validate references, verify Kubernetes identity, obtain fresh Core authorization and values, then return the complete `files` and `ObjectVersion` set. The driver owns tmpfs creation and atomic file publication. **Never write to `target_path` or add a second file writer.** Reject absolute paths, traversal, duplicate outputs, unsupported modes, oversize responses, missing required fields, and partial retrieval. Use stable, nonsecret object identity and revision/version metadata; correctly distinguish delete/recreate of a source path.

Default file mode is `0444`, allowing the documented nonroot consumer to read inside its isolated read-only volume. Offer `0400` only for root consumers. Do not promise arbitrary UID access with `0400`, add executable bits, or silently broaden host socket permissions. Recommend a single JSON bundle for credential pairs requiring consistent application reads. Explain that separate opens across rotation and previously open descriptors can observe different generations.

No provider operation writes Core data or creates Kubernetes Secrets. Ignore client hints such as current object versions as authorization shortcuts. A read timeout is a delivery failure; it does not trigger publication or a mutation retry.

### 5. Package the host service and supported deployment

Extend Nix options with feature-gated CSI configuration and reviewer credential file references. Create a stable tmpfiles directory `/run/secrethub-csi-providers`, owned by `root:secrethub-csi-provider`, mode `0770`, without age cleanup. Add only the Agent service to that supplementary group and whitelist only that path through systemd `ReadWritePaths`; its socket is service-user-owned `0600`. Keep the directory inode across Agent restart and stop/start so the existing driver hostPath mount sees the new socket. Do not add it to the Agent's `RuntimeDirectory` or alter service-wide preservation semantics. The root driver connects through the narrowly mounted directory. Preserve DynamicUser and the original private Agent control socket.

Exercise actual systemd restart and stop/start **without restarting the driver Pod**; record provider-directory identity from host and container and verify new mounts/refreshes recover. Check changing DynamicUser ownership, safe socket replacement, `LoadCredential` delivery, and existing SSH permission regressions. Configuration evaluation alone is insufficient. Preserve private state and socket isolation across all service phases.

Provide pinned upstream-driver manifests/configuration, reference-only SPC and Pod examples, minimal reviewer RBAC, and installation checks preventing native Secret sync. Set `syncSecret.enabled=false`, ship SPC/Pod admission restrictions, and retain Agent-side live-SPC verification. Detect an existing shared driver; do not install a competing instance or silently change another provider's permissions. Set both TokenReview and `serviceaccounts/token` audit rules to Metadata or lower before broader request-body rules, and verify no JWT retention with a RequestResponse catch-all present. Resolve the target cluster's **actual kubelet root** rather than assuming `/var/lib/kubelet`; verify the documented k0s target. Mark untested distributions honestly. Document profile readiness and how missing credentials or bindings fail; Version may answer while Mount is unavailable.

Provide explicit consumption limitations: standard `secretKeyRef`/`envFrom` needs native Secrets; `imagePullSecrets` is a separate kubelet/container-runtime concern; standard Ingress `tls.secretName` requires a Secret. Do not silently enable synchronization to satisfy those interfaces. Exclude `subPath` from the rotation example.

### 6. Verify integration and failure behavior

Run the actual host Agent with the pinned upstream driver against a real disposable Kubernetes API. Use isolated fixtures for fault injection, but do not substitute fixtures for the end-to-end path. Record versions, topology, kubelet root, commands, and redacted outcomes. A source review, successful protobuf compilation, or mocked TokenReview is not deployment acceptance.

Initial mounts fail closed on unavailable/sealed Core, failed TokenReview/live-resource checks, denied policy, revoked Agent, or unavailable audit. During refresh, the last successfully mounted snapshot remains; no new bytes are delivered and no partial set replaces it. Deletion/revocation blocks subsequent delivery but does not retract application memory or already-open files. Observe actual provider errors and mounted generations, not merely Pod `Running` or driver RPC success.

For v1.6.2, validate republish/cache timing experimentally. Document a measured refresh window; do not promise that a rotation interval is a strict update or revocation deadline. Recover after restart/network restoration without serving an unauthorized local copy.

## Release acceptance matrix

| Gate | Required experiment | Passing evidence |
| --- | --- | --- |
| Publication | Publish through the existing owner socket; race two positive-version CAS updates; drop an ACK after Core commit. | One concurrent winner; same-value semantics preserved; ambiguous mutation is `UNCONFIRMED` with explicit reconciliation, never blind retry. |
| Read-only | Attempt publication/write-back, writes to mounted files, and mixed writable/Secret-backed references to one SPC. | Rejected; no new Core version or write audit event; workload cannot reach control sockets. |
| Identity | Swap tokens/metadata between Pods; reuse names across namespaces/clusters; recreate Pod/SA/Node with new UIDs. | Denial for mismatched bindings; no name-only or path-only authorization/cache shortcut. |
| Live verification | Test expired/wrong-audience tokens, reviewer 401/403, unavailable API, deleted or rescheduled resources, and forbidden SPC configuration. | No new delivery; stable redacted failure classification. |
| Policy | Independently deny Agent and workload policies; revoke the Agent certificate or workload binding. | Either denial blocks fresh delivery; no fallback to local owner reads. |
| Outage | Break Core, seal Vault, fail audit persistence, or block TokenReview during initial mount and refresh. | New mounts fail; existing snapshot remains unchanged; failure/staleness observable. |
| Atomicity | Rotate a bundle under continuous reads; fail source two of three and a required field. | One source generation per bundle; no partial projection, premature delivery audit, contradictory request or leaked reservation. |
| Lifecycle | Restart and stop/start Agent without restarting driver; recreate Pod and source path. | Stable provider-directory bind mount, fresh authorization, correct generations, cleanup and no persistent value-cache resurrection. |
| Permissions | Test nonroot `0444` and root-only `0400`; inspect actual runtime directories before/after restart. | Intended reader works; writes and unrelated socket access fail; existing Agent/SSH permissions preserved. |
| Compatibility | Exercise old/new peers and audit v1/v2/v3 replay, ingestion, signatures, projections, and migrations. | Explicit unsupported new flow; previous flows and historical evidence remain valid. |
| No Kubernetes payload | Mount/rotate unique canaries; inspect API objects and decoded etcd evidence. | No application payload in Secrets, ConfigMaps, workload specs, SPC/SPCPS, annotations, Events, or stored modified resources. |
| No incidental persistence | Scan logs/audit/errors and node persistent paths during success, failures, cancellation and restart. | No canary/JWT leakage; Linux tmpfs verified; no swap/core-dump persistence in the supported test environment. |
| Real target | Run host Agent plus upstream driver and actual NixOS systemd tests; validate k0s kubelet paths. | Reproducible commands and observed results, not only mocks or Nix evaluation. |

Generate canaries outside Kubernetes and publish via the host Agent. Never put them in Pod commands, environment values, annotations, manifests, or `kubectl exec` arguments. Compare within the test harness and emit only safe evidence. Check literal and relevant encoded forms. Inspect all resources touched by the integration, not only objects of kind Secret.

Combine resource inventory, API write evidence, decoded etcd inspection, and node/log checks. Raw `strings` over an encrypted or encoded snapshot cannot prove absence. If snapshot or node inspection is unavailable, mark that specific gate BLOCKED and supply exact executable follow-up steps; do not call the no-etcd guarantee verified.

## Completion and handoff

Finish source, tests, configuration, manifests, migrations, and repository documentation together. Update the design/goal only to record justified implementation decisions and measured limitations, preserving the selected scope. Add reproducible verification instructions and a concise operator rollout/rollback procedure. Keep build artifacts and captured evidence free of real credentials.

Run repository-required formatting, compilation, lint/static checks, and relevant tests. Broaden verification only for an identified remaining risk or a required gate. Report every acceptance gate as PASS, FAIL, or BLOCKED with the command, environment, and evidence location. Separate implemented, locally tested, integration-tested, and deployed states.

The final handoff must identify changed modules/contracts, migration requirements, exact driver/tested cluster versions, supported file-consumption examples, measured refresh behavior, retained-snapshot semantics, and remaining blockers. Provide a reviewable diff and instructions for any unavailable test environment. Do not report Phase 1 complete while real host-Agent/driver integration, systemd lifecycle, isolation, or no-etcd acceptance remains unverified. Do not broaden the project to hide a blocker; resolve it within the design or state the precise missing prerequisite.
