# SecretHub Kubernetes Secret Storage — Phase 1 Design

Date: 2026-12-01. Status: accepted Phase 1 contract. See the verification record for implementation and qualification results.

Repository: [gsmlg-dev/secrethub](https://github.com/gsmlg-dev/secrethub).

Reviewed baseline: [`main@ac4980c0d4e74cb416c8d49ca474800d24b1fac8`][repo-baseline]. This is the evidence baseline, not an instruction to reset a newer checkout. Reconcile current code and repository instructions before implementation.

Companion: [Codex Goal](secrethub-kubernetes-goal.md). Maintain both files, with these filenames and relative links, under `docs/kubernetes/` in the repository.

The working implementation and remaining qualification gates are recorded in [Phase 1 implementation and verification](verification.md).

## 1. Decision and first deliverable

SecretHub will provide external storage for application secrets consumed by Kubernetes Pods. Kubernetes integration belongs to the existing **SecretHub Agent**. **Core remains the authoritative encrypted, versioned store and authorization authority.** A trusted publisher submits changes through the existing Agent publication interface; application Pods receive read-only files through the upstream Secrets Store CSI Driver and a new SecretHub provider inside the Agent.

The first supported deployment is an existing **Linux NixOS/systemd host Agent on each participating node**, plus the upstream CSI Driver DaemonSet. This reuses the project's host enrollment, Core-issued mTLS identity and certificate renewal. An Agent DaemonSet is a possible later deployment profile, not a prerequisite for this phase.

The product outcome is a complete, qualified vertical slice: publish an application password through Agent, commit it in Core, mount it in an authorized Pod, rotate it through the same publication path, and demonstrate that this integration has not stored its payload in Kubernetes resources or etcd.

This does not replace Kubernetes' general etcd backend or the native Secret API. Existing consumers of `secretKeyRef`, `envFrom.secretRef`, `imagePullSecrets`, or standard Ingress TLS Secret references require their native integration. Phase 1 supports applications that read files. It must never create native Secrets silently to satisfy an incompatible consumer. [Kubernetes Secrets][k8s-secrets] and [CSI concepts][csi-concepts] describe these different storage and consumption boundaries.

### Invariants

1. Core is the only authoritative SecretHub value store. Publication succeeds only after Core confirms its transaction.
2. Every provider Mount or refresh performs fresh Kubernetes identity verification and a fresh Core read/authorization. Ordinary application reads of an already mounted file do not call Core.
3. Effective permission is the intersection of the authenticated Agent's policy, enabled cluster/node delegation, and enabled workload policy.
4. The CSI path is read-only. It cannot publish, delete, issue credentials, or write mounted changes back to Core.
5. Secret payloads and authentication material are excluded from Kubernetes objects, status, events and telemetry produced by this integration. Nonsecret references and versions are permitted.
6. Failed refreshes cannot publish a partial result. Previously delivered files may remain; denial is not retroactive erasure.

## 2. Existing capabilities and the actual implementation gap

The following are source findings at the reviewed baseline, not new requirements invented for this feature.

| Area | Existing implementation | Phase 1 use or extension |
| --- | --- | --- |
| Static publication | Shared `StaticSecretWrites`, Agent `HostCredentials.LocalAPI`, runtime `secret:write` / `secret:delete`, Core `AgentSecretWrites` | Reuse the existing host publication path and its distinct write/delete permissions. |
| Authoritative values | Core `Secrets` encrypts values, maintains history and uses path revisions for read invalidation | Reuse static storage. Kubernetes is an integration, not a new secret-value engine. |
| Runtime identity | Core-issued Agent mTLS; application principals require an app certificate and are bound to one Agent | Keep Agent identity; add a separate Kubernetes workload principal rather than fabricating an application certificate. |
| Reads and cache | Local and application UDS reads require live Core authorization; the cache is principal-scoped | Do not route Pods through Agent-only local reads. Phase 1 adds no workload value cache. |
| Audit | Fixed, validated access-event schemas v1/v2; durable Agent journal and checked Core audit | Add a bounded workload schema v3 and preserve historical schema semantics. |
| Host lifecycle | NixOS service uses `DynamicUser`, private state/runtime directories and `LoadCredential`; bootstrapper owns enrollment/renewal | Extend the existing Agent service with a separate CSI socket and reviewer credentials. |
| Kubernetes integration | No implemented SecretHub CSI provider or Pod authentication path | Implement provider transport, online workload verification, Core bindings, deployment assets and end-to-end tests. |

Evidence: [write validation][repo-static-writes], [Core publication][repo-agent-writes], [Agent publication API][repo-local-api], [runtime principals][repo-principal], [runtime authorization][repo-authorization], [value storage][repo-secrets], [cache][repo-cache], [audit schemas][repo-audit-event], and [NixOS service][repo-flake]. The repository's `SecretHub.Core.K8s` placeholder is not a working Kubernetes identity client. Human-specific `SecretHub.Access` is not the owner of this machine workload flow.

## 3. Ownership and trust boundaries

```mermaid
flowchart TD
    P["Application Pod"] -->|"read mounted files"| D["Secrets Store CSI Driver"]
    D -->|"provider UDS"| A["SecretHub host Agent"]
    A -->|"TokenReview and metadata GET"| K["Kubernetes API"]
    A -->|"mTLS workload read"| C["SecretHub Core"]
    W["Trusted host publisher"] -->|"private Agent socket"| A
    A -->|"existing publication RPC"| C
```

| Component | Owns | Does not own |
| --- | --- | --- |
| Core | Encrypted static values, versions/revisions, Agent authentication, delegation/workload bindings, policy decisions and authoritative audit | Kubernetes API credentials, TokenReview, Pod discovery or CSI filesystem operations |
| Host Agent | Kubernetes verification, request validation, provider RPC, Core communication, response projection and delivery audit | An independent authoritative vault, offline publication queue, native Secret synchronization |
| Upstream CSI Driver | Kubelet integration, provider calls, Linux tmpfs, atomic file-tree publication, mount/unmount and status | SecretHub policy decisions or Core publication |
| Trusted publisher | Deliberate, separately authorized mutations through the existing private host interface | Implicit authority inherited by every Pod |
| Application | Reading the mounted files and applying/reloading updated credentials | Automatic credential reload merely because a file changed |

Core **trusts an authenticated, explicitly delegated Agent's Kubernetes assertion**. It does not independently verify the Pod token. The Agent proves the Pod identity to Kubernetes and Core checks that this Agent may represent that cluster/node and that the workload may read the path. Audit must preserve this distinction.

Node root, kubelet, the privileged driver, the host Agent and its reviewer identity are within the trust boundary. This design does not protect mounted plaintext from a compromised node administrator. An attacker who controls a delegated Agent can forge assertions within the authority Core has delegated to it; restrict both Agent policies and node bindings accordingly.

## 4. Supported deployment and bootstrap

### 4.1 Version and filesystem baseline

Pin the initial upstream integration to **Secrets Store CSI Driver v1.6.2**, commit [`10cd116be04e012b283c0811618b182b20741e89`][csi-baseline]. Its chart declares Kubernetes `>=1.30.0-0`; this is an upstream installation range, not evidence that SecretHub has qualified every version. Record the exact chart, images/digests, Kubernetes, kernel, OTP/Elixir and SecretHub versions used in acceptance. Reconcile a newer driver deliberately rather than installing an unpinned latest release. [Chart][csi-chart]

Use a dedicated host directory and socket:

- Host directory: `/run/secrethub-csi-providers`.
- Provider socket: `/run/secrethub-csi-providers/secrethub.sock`.
- Explicit driver `linux.providersDir`: the same host directory, mounted as the provider directory inside the driver.
- Provider name in SecretProviderClass: `secrethub`.

Keep the provider directory's inode stable across Agent restart and stop/start. Create it through systemd-tmpfiles as `root:secrethub-csi-provider`, mode `0770`, with no age-based cleanup. Add only the Agent service to that dedicated supplementary group and allow that exact directory through `ReadWritePaths` for its systemd filesystem sandbox. The socket is owned by the current Agent service user and mode `0600`; the existing root driver can connect. Order directory preparation before the Agent and driver start. Preserve `DynamicUser`; no root Agent is needed.

Do not include this directory in the Agent's `RuntimeDirectory` list or change the service-wide `RuntimeDirectoryPreserve` setting. Normal service-owned runtime cleanup could replace the directory while the running driver's hostPath bind mount still references the old inode. The Agent safely replaces only its own socket, never the parent directory. Keep existing Agent runtime/state cleanup unchanged. Verify restart and stop/start recovery **without restarting the driver Pod**, including the directory identity seen from host and container. Reboot may recreate `/run` together with the driver mounts. [systemd directory lifecycle][systemd-exec]

Do not relax `/run/secrethub-agent` or expose `agent.sock`. The new static group grants access only to the dedicated provider directory and is not assigned to application users or Pods.

Only the driver receives the provider directory mount. Application Pods receive only their projected volume. The Agent needs no kubelet Pod directory, privileged mode, `CAP_SYS_ADMIN`, mount propagation or arbitrary host filesystem access. The upstream driver retains the privileges required for its own mount operations. Discover the actual kubelet root directory, particularly on k0s, and set `linux.kubeletRootDir` explicitly when required. [Driver deployment][csi-daemonset]

### 4.2 Two independent machine credentials

**Core identity:** preserve the current host-key enrollment, operator approval, Core-issued mTLS certificate, private Agent state and existing runtime bootstrapper/renewal logic. Neither the Pod JWT nor reviewer credentials replace this identity. Do not store Core private keys in Helm values, ConfigMaps, Kubernetes Secrets or the Nix store.

**Kubernetes reviewer identity:** the operator provisions a dedicated Kubernetes client certificate and key on the host, with an explicit API server URL and CA. Pass private material through runtime credential files and `LoadCredential`; validate server certificate and hostname. Phase 1 supports this concrete client-certificate profile. It does not execute arbitrary kubeconfig `exec` plugins or borrow cluster-admin/kubelet credentials.

Grant the reviewer only:

- `create` on `authentication.k8s.io/tokenreviews`.
- `get` on Pods and ServiceAccounts in configured namespaces.
- `get` on the configured Node, constrained by resource name where practical.
- `get` on SecretProviderClasses in configured namespaces, for the checks below.

It needs no access to Secret values, workload mutation, RBAC mutation, token issuance or certificate approval. TokenReview uses the configured client identity; the workload's dedicated-audience token is reviewed, not used as the reviewer's bearer credential. Reviewer certificate issuance/renewal remains operator-managed in this phase. Document expiry monitoring and a controlled credential replacement/service restart; failure must prevent new delivery.

The optional Agent profile has explicit cluster ID, node name/UID, API endpoint/CA, reviewer certificate/key paths, workload audience and provider socket configuration. It is disabled by default. Private keys, JWTs and endpoints cannot be supplied by a SecretProviderClass. Existing non-Kubernetes Agent services must retain their behavior.

## 5. Workload authentication in Agent

Configure `CSIDriver.spec.tokenRequests` with a dedicated audience, initially `secrethub`, and a short requested token lifetime. Enable Pod metadata forwarding. The actual audience is deployment configuration and must match both Agent validation and driver configuration. [CSI token requests][csi-token-requests]

For **each** Mount/refresh, perform this bounded pipeline:

1. Validate request size and structure without logging request bodies. Reject duplicate normalized keys in all JSON envelopes, including nested token and projection JSON. Extract the expected audience's token from the reserved CSI token envelope; require a nonempty token and bounded expiration metadata.
2. Submit the exact token to the fixed Kubernetes API using `authentication.k8s.io/v1 TokenReview`, with `spec.audiences` containing the configured audience. Require `authenticated=true`, no review error, and an explicit matching returned audience. Missing audience evidence is a denial.
3. Require a ServiceAccount username and UID consistent with the authenticated namespace/SA and a token bound to a concrete Pod name/UID. Where TokenReview does not expose all binding metadata, decode the **same successfully reviewed token** to extract Pod-bound claims and cross-check them. Parsing a JWT without a successful TokenReview is never authentication. Reject unbound tokens and expired tokens.
4. GET the live Pod and ServiceAccount. Match Pod name, namespace, UID, ServiceAccount name/UID and the CSI-supplied Pod metadata. Reject a deleted/terminating Pod or a replacement object with the same name and a different UID.
5. GET the configured Node and match its current UID. Require the Pod's `spec.nodeName` to equal this node. Node claims in a JWT are not a substitute for this check.
6. Resolve the named SecretProviderClass in the Pod namespace. Find all live Pod volumes using `secrets-store.csi.k8s.io` and this class. Require at least one match and require **every matching reference** to have `csi.readOnly=true` and no `nodePublishSecretRef`. The provider proto does not reliably identify an individual Pod volume, so one valid reference cannot excuse another forbidden reference. Require provider `secrethub` and an empty/absent `spec.secretObjects`.
7. Parse projection configuration from the live class. Require the provider-owned request parameters to agree with its canonical configuration; reject conflicting volume-attribute overrides. The class determines requested projection, while Core independently determines authorization.
8. Only then construct the typed workload assertion and call Core. No positive identity cache and no workload value cache are introduced in phase 1. If Kubernetes or Core is unavailable, do not fall back to local Agent privileges or previously cached values.

Use exact identity tuples, not display names or caller labels. Two independently authenticated Pods using the same authorized ServiceAccount may legitimately share access; impersonating another Pod by substituting its metadata must fail. A dedicated ServiceAccount per access boundary is the supported isolation model. No Pod-label or annotation authorization is added in phase 1.

TokenReview and the live GET checks have a normal distributed race: a Pod can terminate immediately after validation. The assertion is valid only for a short current request; the design does not promise a distributed transaction between Kubernetes and Core. [Kubernetes ServiceAccount verification][k8s-sa]

## 6. Core workload authorization

### 6.1 Minimal persistent metadata

Add schemas in Shared and migrations/contexts in Core, following repository ownership. Names below express the contract; implementation may adapt module names to existing conventions.

| Record | Required meaning |
| --- | --- |
| Kubernetes cluster | Operator-assigned stable UUID, display name, enabled state and authorization revision; no API credentials |
| Node binding | Authenticated Agent ID bound to cluster UUID, node name and node UID, with enabled state and revision |
| Workload binding | Cluster UUID, namespace, ServiceAccount name and UID, enabled state/revision, and associated existing read policies |

Allow one active cluster/node delegation per Agent in phase 1. Enforce uniqueness for an active node binding and an exact workload identity tuple. Recreated nodes or ServiceAccounts require an explicit binding update; a reused name must not silently regain the old UID's permissions. Keep binding state changes auditable and part of the existing authorization-version/locking protocol.

Provide minimal operator create/read/update/disable commands through the existing protected management boundary or CLI. A complete new UI is not required. Preserve Caddy mTLS and existing machine/management route separation; do not add application accounts or an admin login.

### 6.2 A distinct, read-only runtime contract

Negotiate capability **`kubernetes_read_v1`** and handle event **`secret:read_workload`** on the authenticated Agent runtime channel. Advertising this capability also promises workload audit-v3 ingestion over the existing negotiated audit transport; do not advertise or enable it until both are ready. Do not reuse `secret:read_local`, impersonate the existing app-certificate principal, or accept this operation on a legacy unauthenticated channel.

| Request group | Fields / source |
| --- | --- |
| Resource | Canonical static `path`; latest value only |
| Delegation | `cluster_id`, `node_name`, `node_uid` |
| Workload | `namespace`, `service_account_name`, `service_account_uid`, `pod_name`, `pod_uid` |
| Assertion window | `verified_at`, `expires_at`, produced only after successful Agent verification |
| Correlation | Bounded UUID `audit_request_id` and `audit_attempt_id` |

Agent identity and certificate association come from the authenticated channel, never request fields. No raw Pod JWT, reviewer key/token, kubeconfig, arbitrary metadata or inline secret value crosses this protocol.

Use a request-local assertion lifetime of at most 30 seconds, additionally bounded by the reviewed token's expiry. Core checks the timestamp window with a small documented clock-skew allowance; it must reject expired or excessively future-dated assertions. The timestamp is a bounded Agent assertion, not an independent Kubernetes proof. Do not persist it as a reusable bearer token or workload session.

Core resolves a typed `KubernetesWorkloadPrincipal` from the channel and stored bindings, and checks:

1. Current Agent identity, certificate/runtime eligibility and enabled cluster/node binding.
2. Exact workload tuple and enabled workload binding.
3. **Agent policy AND workload policy**, with existing deny precedence, for a static read of the canonical path.
4. Current vault availability, secret existence and checked audit persistence.

Reuse the policy evaluator, encrypted reads, version/revision machinery and authorization transaction pattern. Extend subject binding resolution and lock ordering so concurrent policy/binding revocations cannot bypass the established consistency model. Do not merely check metadata outside the transaction and then call an Agent-only reader. [Authorization versions][repo-auth-versions]

Return the value, value format, current secret version, monotonic path revision, resolved workload binding ID/revision and Core audit event ID. Phase 1 always returns a full freshly authorized value; there is no workload `known_revision` or `not_modified` optimization. Do not use the existing node-local cache to satisfy a workload read.

Policies authorize **whole static secret paths**. Selecting fields in a class is projection, not field-level authorization. Store separately authorized data at separate paths. Do not imply that omitting a field from a manifest prevents an already authorized workload from requesting it in another approved projection.

## 7. CSI provider protocol and projection

Implement the upstream `v1alpha1.CSIDriverProvider` service over the dedicated UDS. Pin the upstream proto and retain its license. Use generated Elixir protobuf bindings and a supported gRPC stack if its Unix-socket server behavior works in the assembled Agent release. Prove that compatibility at the first implementation milestone. If it cannot work through supported interfaces, document the evidence and use a narrowly scoped, Agent-supervised transport adapter; identity verification, authorization and projection remain in Agent. Do not fork the CSI Driver or move this domain into a separate vault service. [Provider protocol][csi-proto]

| Contract | Required behavior |
| --- | --- |
| `Version` | Return `v1alpha1`, runtime name `secrethub`, and the actual semver-compatible runtime version. It may answer while Core is temporarily unavailable. |
| `MountRequest.attributes` | Decode JSON, including the nested audience-to-token JSON. Treat the entire structure as sensitive because it carries tokens. |
| `MountRequest.secrets` | Accept JSON `null` or `{}` as empty credentials, or an object containing only the supported reserved service-account-token transport key. Reject arbitrary application credentials. Do not reject every nonempty map indiscriminately. |
| `target_path` | Never use it to write, chmod, chown, traverse, delete or identify authorization scope. Filesystem publication belongs to the driver. |
| `permission` | A compatibility input, not a command or path. Apply validated provider file modes explicitly. |
| `current_object_version` | Accept an empty list. Do not infer first mount or skip file production from it. |
| Successful response | Complete `files` and nonempty `object_version` lists, produced only after all requested paths/fields pass. |
| Failure response | Bounded nonsecret reason/status, no file contents or partial success. Never return an empty successful projection as a revocation mechanism. |

The pinned driver copies kubelet tokens into provider attributes; on newer Kubernetes it may also carry them in the `secrets` map. Conflicting copies must be rejected. Its normal and refresh paths call `MountContent` with no existing object-version map, so complete responses are required every time. The proto has no provider Unmount, Delete or Write RPC. [Pinned node server][csi-nodeserver]

### 7.1 Projection schema

Define one small versioned schema in Shared, with string parameter `formatVersion` equal to `"1"` and `objects` containing a JSON-array string in SecretProviderClass parameters. Reject unknown provider-owned configuration keys. Allow the explicitly supported kubelet/driver metadata keys separately; they are not arbitrary provider configuration.

Each object has one canonical `path` and a nonempty list of output files. Each output has:

- `file`: a normalized relative path in the volume.
- `format`: `text` or `json`.
- `field` for `text`, or a nonempty explicit `fields` list for a selected-field JSON object.
- Optional `fileMode`: `0444` or `0400`, encoded as a configuration string and converted to integer protobuf mode bits.

Read each distinct Core path once per Mount, then derive all its files from that same value/version. Text preserves the existing UTF-8 field's bytes exactly, without added newlines. JSON is deterministic UTF-8 with explicitly selected keys. Missing fields, incompatible value shape, unknown formats or duplicate path definitions fail the whole call. Do not add templates, executable expressions, automatic base64 decoding, credential generation or historical-version selection.

Default mode is **0444**, allowing non-root processes in explicitly selected consuming containers to read a read-only mount. Mode **0400** is available for qualified root consumers. The provider protocol has no UID/GID fields; do not promise that 0400 works for arbitrary non-root users or implement `target_path` chown to make it work. Do not advertise `fsGroup` behavior until tested with the pinned driver and node profile.

Reject absolute paths, empty segments, `.`/`..` segments, names beginning with `..`, NUL/control characters, backslashes, duplicate destinations, noncanonical forms and file/directory prefix collisions. A conservative initial limit is 240 UTF-8 bytes per output path. No output symlinks or executable/write-enabled file modes are supported.

Initial limits: 16 distinct source paths, 64 output files, 256 KiB total file contents and 1 MiB total encoded provider response per Mount; preserve the current Core per-value validation limits. Bound input JSON to 128 KiB and an individual workload token to 16 KiB. Enforce limits before allocation where possible and again after encoding. These are SecretHub phase-1 limits, not a claim that all CSI providers have a 1 MiB transport limit. Current static publication accepts bounded UTF-8 string maps, so arbitrary binary storage is outside this phase. [Static value limits][repo-static-writes]

Use `static:<canonical-path>` as the stable nonsecret object ID, once per source path. Its version string must include both Core secret version and monotonic path revision, with a documented deterministic encoding. This avoids confusing deletion/recreation with an old generation. Never use plaintext or a password-derived hash as an object ID or public version.

## 8. Publication back to Core

The phrase “sync back to Core” means **submit to Core and wait for its commit**, using the existing trusted host publication interface. It does not mean a new local database, eventual replication, mounted-file watcher or offline outbox.

Reuse `secret_put` / `secret_delete`, `secret_write_v1`, the current static-value validation, dedicated write/delete policies and mutation audit. A successful response contains operation/path/version metadata, not an echo of the value. The CSI handler must have no route to these mutation operations. [Core write transaction][repo-agent-writes]

Preserve actual CAS behavior:

- `expected_version`, when supplied, is a positive integer. Omitted means the current upsert behavior; it is not create-if-absent. Zero is invalid.
- Core checks the expected version before deciding that identical data is `unchanged`. A stale expected version conflicts even if bytes happen to match.
- `unchanged` creates no new version after a valid, authorized comparison.
- A timeout after submission is **`UNCONFIRMED`**: Core may have committed. It is neither confirmed success nor proof that nothing changed.

Reconcile ambiguity through an authorized read-back and/or authoritative audit evidence before deciding on a new mutation. A write-only publisher may need an authorized operator to reconcile; do not grant read permissions merely to simplify recovery. Do not claim exactly-once publication or blindly retry with a stale expected version. Concurrent-publisher and lost-acknowledgment tests are required. [Agent result semantics][repo-local-api]

## 9. Refresh, consistency and revocation

Enable upstream rotation with `enableSecretRotation=true`. The initial `2m` profile allowed a Pod to start with an empty volume after a denied initial mount. The qualified v1.6.2 profile uses `rotationPollInterval: "0s"` so every kubelet publish reaches the provider. Kubelet `RequiresRepublish` scheduling controls the next update opportunity. The zero-duration cache adds no extra waiting time and gives no fixed update or revocation deadline. Qualify and report an observed window under controlled test conditions. [Rotation behavior][csi-rotation]

The provider fetches every required object, constructs a complete in-memory response and only then returns success. The driver owns AtomicWriter publication and cleanup. A single Core object gives one source snapshot; a single provider response gives a complete projection; the driver's directory switch publishes the files together. These do not imply a transaction across separate Core paths or multiple application file opens. [Driver client][csi-provider-client] and [AtomicWriter][csi-atomic-writer]

Use one selected-field JSON bundle when username/password or certificate/key must be consumed as one coherent document. An application opening two files across a directory switch can see different generations; an already open file descriptor can retain old bytes. Document directory/file reopening and application reload. Do not use `subPath` in the rotation example. There is no synchronized rollout guarantee across Pods or nodes.

| Condition | New mount / new provider delivery | Previously delivered snapshot |
| --- | --- | --- |
| Core healthy, identity and policy allowed | Return complete current files | Driver may replace with the newly authorized projection |
| Core sealed, unreachable or audit unavailable | Fail closed | Last successful files may remain |
| Kubernetes API/reviewer failure or invalid token | Fail closed | Last successful files may remain |
| Binding/policy revoked, secret deleted or required field missing | Deny/fail; no empty-success fallback | Bytes and open descriptors are not recalled |
| Agent restart or socket replacement | Calls fail until dependency recovery, then re-verify | Existing driver mounts may remain |
| Pod deleted | No new delivery for deleted identity | Driver unmounts; Core source is not deleted |

The pinned driver masks certain remount failures when replying to kubelet. Pod `Running`, `NodePublishVolume` success or an old `mounted=true` status therefore cannot prove a successful refresh or current authorization. Observe provider failures, actual returned versions, last successful delivery and application reads. [Remount failure handling][csi-nodeserver]

Revoking a SecretHub binding prevents future authorized deliveries; it does not revoke the password at its upstream database or erase application memory. If immediate credential invalidation is required operationally, revoke/rotate at that upstream system as well. Automated upstream credential rotation is outside this phase.

## 10. Preventing payload persistence in Kubernetes

The supported path retains nonsecret metadata in etcd: Pod/volume specifications, SecretProviderClass references/mappings, RBAC, and SecretProviderClassPodStatus object IDs/versions. Application secret values are never sent to a Kubernetes create/update/patch operation by SecretHub.

Required deployment controls are cumulative:

1. Render/install the driver with `syncSecret.enabled=false`, using a dedicated ServiceAccount without inherited native Secret permissions.
2. Require absent/empty `spec.secretObjects`. Ship a validating admission policy for SecretHub classes and check the live class again in Agent. This covers configuration drift as well as initial installation.
3. For the supported workloads, forbid `nodePublishSecretRef`, mixed writable references to the same class, inline credentials and unsupported provider parameters. Include the corresponding Pod admission checks, and allow only the documented kubelet token envelope as authentication input.
4. Verify effective driver and reviewer RBAC has no native Secret read/write privileges introduced by this feature. Driver Pod/status/event permissions remain those required by the pinned chart.
5. Keep raw attributes, token reviews, response files and secret-bearing exceptions out of logs, events, metrics, traces and crash output. Configure Kubernetes audit rules for both `authentication.k8s.io/tokenreviews` and core `serviceaccounts/token` at Metadata or a lower level, ahead of broader Request/RequestResponse rules. TokenReview requests and TokenRequest responses can contain JWTs; protect both. Verify these exceptions against a deliberately broader audit policy in the isolated test cluster. [Kubernetes audit policy][k8s-audit]

Turning off chart Secret-sync RBAC alone is not a provider protocol switch, and `readOnly: true` alone does not prevent native Secret synchronization. The full SecretProviderClass is not present in the provider proto; this is why the design includes live class verification and admission, rather than merely searching its parameters for `secretObjects`. [Base RBAC][csi-role] and [optional sync RBAC][csi-sync-role]

Installation preflight must detect an existing driver with the same CSI name. Do not install a competing driver or silently change a shared installation that other providers depend on. A shared installation with broad Secret privileges is outside this phase's qualified profile until the operator resolves the conflict and effective permissions pass the same checks.

Linux projected payloads exist transiently in Agent/driver memory, the provider response, tmpfs and consuming processes, in addition to Core's encrypted storage. Add no persistent plaintext staging files or workload caches. Qualify tmpfs behavior with swap disabled and Agent/driver/core-dump controls documented; tmpfs alone is not a promise that memory can never be persisted. Existing encrypted Core backups remain an expected storage location. [CSI security characteristics][csi-concepts]

This guarantee covers the implemented path and its installation. It cannot stop an independently privileged application or administrator from copying a value into another Kubernetes object. Historical native Secrets, prior etcd snapshots and pre-existing application logs are not automatically removed by adopting CSI.

## 11. Audit and operational evidence

Add a **version 3 workload read envelope** to the current bounded audit contract. Preserve v1/v2 canonical encoding, historical signature verification and existing application attribution. Do not append arbitrary metadata to schemas that currently reject unknown fields. [Access audit ADR][repo-audit-adr]

V3 retains the existing base envelope and adds exactly these seven fields:

| Field | Constraint |
| --- | --- |
| `principal_type` | Always `kubernetes_workload` |
| `workload_binding_id` | Core binding UUID; nullable before resolution; required for a granted Core decision |
| `cluster_id` | Operator cluster UUID |
| `node_uid` | Nonempty opaque Kubernetes UID, at most 128 UTF-8 bytes, no control characters |
| `kubernetes_namespace` | Valid Kubernetes namespace name, at most 63 ASCII bytes |
| `service_account_uid` | Nonempty opaque Kubernetes UID, at most 128 UTF-8 bytes, no control characters |
| `pod_uid` | Nonempty opaque Kubernetes UID, at most 128 UTF-8 bytes, no control characters |

All seven keys are present in normalized v3 envelopes. Before verification, identity fields other than `principal_type` may be null and must not contain unverified caller assertions. After verification, the cluster/node/namespace/SA/Pod fields are required; binding ID may remain null in Agent events until Core resolves it. Request-contract Pod/Node/SA names use their Kubernetes naming rules and a maximum of 253 ASCII bytes; UIDs are opaque strings, not assumed to be UUIDs.

Fix `application_id=null`. For verified workload events use `identity_status=verified` and `attribution=agent_kubernetes`: Agent phases mean successful local Kubernetes verification; Core phases mean a checked delegated Agent assertion and bindings. Unverified rejection/admission events use `identity_status=unverified`, `attribution=none`, and no claimed verified identity. The existing audit-stream `namespace` is not a Kubernetes namespace.

V3 uses operation `read`, the existing phase/outcome vocabulary, the v1 bounded reason vocabulary, and these additional reasons: `kubernetes_unavailable`, `reviewer_unauthorized`, `invalid_workload`, `binding_denied`, `capability_unavailable`, `projection_invalid`, `projection_aborted`. Map unexpected errors to `internal_error`. Keep UUID validation for existing correlation/event IDs, at most 34 envelope keys, 4096 encoded bytes per event, 100 events and 131072 bytes per batch. Unknown/duplicate keys remain invalid. Select v3 specifically for workload operations; do not globally change `schema_version_for("read")` or add null v3 fields to old canonical envelopes.

Core stamps the authenticated Agent and resolved binding. Agent-originated events cannot manufacture Core-decision phases or independently verified attribution. Denied/unverified requests must not promote caller-supplied names/UIDs to verified identity. A successful Core read, provider response and actual application use are different facts; record only the phase actually observed. Workload events must not inflate existing verified-application statistics.

Reuse the durable Agent journal and Core checked audit transaction. **Each distinct source path has its own journal reservation, request UUID and attempt UUID.** Generate one Agent-owned Mount UUID and put it in the existing `client_correlation_id` to associate those separate reads; it is correlation, not an authorization input. Reserve capacity for all paths before the first Core value fetch. Reusing one request ID for several paths would contradict the existing per-request audit projection. [Audit aggregation][repo-access-audit] and [journal reservation][repo-audit-journal]

Only after every source and projection succeeds may all paths receive release-intent observations. Record successful response phases only at an observable transport-send boundary, never immediately after an individual Core read. If another path fails or the Mount is cancelled, already read paths finish without delivery using `projection_aborted`; finish/release unused reservations for paths never fetched. Preserve the successful Core-read evidence independently. If the transport cannot confirm delivery, record uncertainty rather than inventing success. A three-source request failing at its second source must not falsely deliver the first, fetch the third, exhaust reservations or create contradictory audit projections.

Audit admission/persistence failure fails closed. No token, value, secret-derived digest, arbitrary exception string or raw request dump enters that journal.

Expose bounded metrics for provider result/reason, Kubernetes verification latency/failure, Core read latency/failure, in-flight requests and refresh success/failure. Keep secret paths, Pod UIDs and individual secrets out of unbounded metric labels. Durable audit may contain validated nonsecret identifiers. Operational status may include profile readiness and dependency failure; it must not reveal secret values. Use provider/driver evidence and SPCPodStatus for version observation without adding a persistent per-mount value/session store.

## 12. Runtime, compatibility and implementation layout

Keep domain validation and projection as pure functions. Isolate Kubernetes HTTP, gRPC transport, Core RPC and clocks behind small injectable boundaries; use OTP supervision for lifecycle and bounded concurrency. No new umbrella application is necessary.

Suggested ownership:

| Location | Work |
| --- | --- |
| `secrethub_shared` | Projection/assertion contracts, typed workload principal/schema helpers, v3 audit validation |
| `secrethub_agent` | Optional Kubernetes verifier/client, provider service, projection orchestration, delivery audit, dedicated socket lifecycle |
| `secrethub_core` | Cluster/node/workload bindings, migrations, policy association/version integration, authoritative workload read |
| `secrethub_web` | Capability negotiation and authenticated runtime dispatch; minimal existing-boundary management endpoints if required |
| Root configuration / `flake.nix` | Feature configuration, stable tmpfiles provider directory, dedicated group, runtime credentials and release dependencies |
| Deployment/docs/tests | Pinned driver configuration, reviewer RBAC, admission policy, file-consuming example, reproducible acceptance harness |

Start with at most 16 concurrent Mount handlers per node and a 30-second overall deadline, with shorter bounded downstream deadlines. Respect cancellation; do not leave asynchronous secret sends running after request termination. Set finite request/body/mailbox limits and use redacted typed errors. Concurrent/remount ordering must be tested with the actual driver; document its per-target serialization assumptions and do not claim an anti-rollback ordering guarantee solely from provider function completion order.

Deploy additive Core schemas, authorization and audit support before enabling capable Agents. Unsupported/missing capabilities fail the Kubernetes feature explicitly; no downgrade to Agent-wide reads. Feature disablement stops new provider deliveries and preserves existing unrelated runtime behavior. Before downgrading Core past v3 support, stop new workload operations and drain/acknowledge existing v3 journal entries. An unavailable drain is a rollback blocker, not permission to discard evidence. Remove feature workloads before incompatible schema removal; rollback must not re-enable native Secret sync or delete authoritative Core values.

No persistent reconciliation jobs are needed for this request/response phase. If implementation discovers a justified durable Core job, follow the current repository's **Styx** direction; do not introduce Oban based on older planning documents.

## 13. Acceptance and delivery boundary

The [Codex Goal](secrethub-kubernetes-goal.md) contains the execution milestones and test matrix. Required evidence includes:

- Real upstream Version/Mount interoperability through the UDS and an assembled Agent release.
- Core-confirmed publication, concurrent CAS conflict, unchanged semantics, and a deliberately lost acknowledgment after commit.
- Successful non-root Pod consumption, coherent JSON bundles, source rotation and full failure/recovery behavior.
- Wrong audience/UID/node/cluster, recreated SA/Pod, forbidden paths and the independent Agent/workload policy intersection.
- Rejected Secret sync and inline credentials, effective RBAC verification, no access to Agent sockets from application Pods.
- Canary absence from relevant Kubernetes resources, API writes, status/events/logs and a decoded disposable-cluster etcd inspection. Generate the canary outside manifests and publish it through Agent; never put it in Pod commands, environment values or exec arguments. Scanners report only pass/fail and locations, not payloads.
- Real NixOS/systemd host-service ownership, credential loading and restart/renewal regression checks, including restart and stop/start without recreating the driver Pod or its provider-directory bind mount. A generic kind test is not evidence that k0s paths or NixOS `DynamicUser` behavior work.

An etcd raw-byte search alone is insufficient because stored objects may be serialized or encrypted. Combine decoded resource inspection, API-write evidence and an isolated snapshot inspection appropriate to the test cluster. No claim is made about historical snapshots outside the test scope. If cluster access or privileged inspection is unavailable, mark that acceptance item **BLOCKED** and retain the exact reproduction procedure; compilation and mocks do not substitute for it.

Implementation completion means code, migrations, deployment assets, examples, operational documentation and verified evidence for this scope. Production deployment, migration/removal of existing native Secrets, release publication and upstream credential invalidation are separate operator actions, not authorized by this design document alone.

## 14. Explicitly deferred

Agent-as-DaemonSet bootstrap; Windows; workload value caches/offline mounts; offline publication queues; Pod writes/write-back; arbitrary binary encoding or templates; historical mounts; field-level ACLs; dynamic ServiceAccount credentials; Kubernetes KMS; ESO/native Secret sync; registry credential providers; general Ingress integration; new user/admin systems; full management UI; and automatic migration of existing cluster secrets.

These can be considered independently after the first external-storage and file-delivery slice is qualified. None is a reason to widen or postpone the phase-1 implementation.

## Sources

Repository links below are pinned to the reviewed SecretHub commit. Upstream implementation links are pinned to CSI Driver v1.6.2; general Kubernetes/CSI documentation is supplementary and should be rechecked when qualifying another version.

[repo-baseline]: https://github.com/gsmlg-dev/secrethub/commit/ac4980c0d4e74cb416c8d49ca474800d24b1fac8
[repo-static-writes]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_shared/lib/secrethub_shared/static_secret_writes.ex
[repo-agent-writes]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/agent_secret_writes.ex
[repo-local-api]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_agent/lib/secrethub_agent/host_credentials/local_api.ex
[repo-principal]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/runtime_principal.ex
[repo-authorization]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/runtime_authorization.ex
[repo-secrets]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/secrets.ex
[repo-cache]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_agent/lib/secrethub_agent/cache.ex
[repo-audit-event]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_shared/lib/secrethub_shared/access_audit/event.ex
[repo-flake]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/flake.nix
[repo-auth-versions]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/authorization_versions.ex
[repo-audit-adr]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/docs/adr/0001-application-access-audit.md
[repo-access-audit]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_core/lib/secrethub_core/access_audit.ex
[repo-audit-journal]: https://github.com/gsmlg-dev/secrethub/blob/ac4980c0d4e74cb416c8d49ca474800d24b1fac8/apps/secrethub_agent/lib/secrethub_agent/access_audit/journal.ex
[k8s-secrets]: https://kubernetes.io/docs/concepts/configuration/secret/
[k8s-sa]: https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/
[k8s-audit]: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
[systemd-exec]: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
[csi-baseline]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/commit/10cd116be04e012b283c0811618b182b20741e89
[csi-chart]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/charts/secrets-store-csi-driver/Chart.yaml
[csi-daemonset]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/charts/secrets-store-csi-driver/templates/secrets-store-csi-driver.yaml
[csi-proto]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/provider/v1alpha1/service.proto
[csi-nodeserver]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/pkg/secrets-store/nodeserver.go
[csi-provider-client]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/pkg/secrets-store/provider_client.go
[csi-atomic-writer]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/pkg/util/fileutil/atomic_writer.go
[csi-role]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/charts/secrets-store-csi-driver/templates/role.yaml
[csi-sync-role]: https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/charts/secrets-store-csi-driver/templates/role-syncsecret.yaml
[csi-token-requests]: https://kubernetes-csi.github.io/docs/token-requests.html
[csi-concepts]: https://secrets-store-csi-driver.sigs.k8s.io/concepts
[csi-rotation]: https://secrets-store-csi-driver.sigs.k8s.io/topics/secret-auto-rotation
