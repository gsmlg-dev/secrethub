# Install the SecretHub CSI profile

This profile uses the Linux host SecretHub Agent and a dedicated Secrets Store CSI Driver v1.6.2 installation. It requires the two Core migrations, typed runtime authorization, a Core-issued Agent certificate, and a separate Kubernetes reviewer client certificate.

## Prepare the host and API

1. Confirm the intended Kubernetes context and the set of participating Nodes. On each host, pass the running kubelet's PID to `infrastructure/kubernetes/preflight.sh kubelet-root PID`. Use the reported absolute path for Helm. The k0s host inspected during implementation explicitly passes `--root-dir=/var/lib/k0s/kubelet`. Recheck the participating hosts, including nodes with a custom k0s data directory. The chart profile takes one common kubelet root.
2. Provision a distinct Kubernetes reviewer certificate and key. The certificate CN must match the exact reviewer username used in RBAC. The example uses `secrethub-reviewer` with no additional group membership. Use a certificate trusted by the Kubernetes API and the CA bundle that verifies the API HTTPS endpoint. Keep the certificate, key and CA in host runtime files. The Agent option takes quoted absolute filenames and systemd supplies the files through `LoadCredential`. Use a separate reviewer per Node when limiting each certificate to its local Node. Monitor certificate expiry and restart the Agent after installing updated runtime files.
3. Apply the additive Core migrations before deploying capable Core code. Through the Caddy-protected `/admin/api/kubernetes` routes, create an enabled cluster under `clusters`, bind the exact Core Agent UUID and Kubernetes Node UID under `nodes`, and bind the workload namespace, ServiceAccount name and live UID under `workloads`. Associate a static read policy with the workload through `workloads/<binding-id>/policies`. The Agent's own static read policy must also grant the requested path. Create the example ServiceAccount before reading its UID. A replacement Node or ServiceAccount needs an operator binding update.
4. Configure `services.secrethub-agent.kubernetes` on each prepared NixOS host. Set `enable = true`, `clusterId`, `nodeName`, `nodeUid`, `apiUrl`, `audience = "secrethub"`, `caFile`, `reviewerCertFile`, and `reviewerKeyFile`. Check that the prepared directory is `root:secrethub-csi-provider` with mode `0770`. After startup, the Agent user owns `/run/secrethub-csi-providers/secrethub.sock` with mode `0600`. The existing control sockets remain in their own directories.
5. Put the Metadata rules for `authentication.k8s.io/tokenreviews` and core `serviceaccounts/token` ahead of rules that log bodies. The supplied policy has a RequestResponse catch-all for disposable qualification. For an existing audit policy, merge the first rule ahead of broader rules to retain the site's policy for other resources.

An API CNAME or IP needs to match the API server's TLS certificate. An unavailable reviewer credential, disabled binding, unavailable Core, or sealed Vault blocks Mount even if the provider Version RPC succeeds.

## Install through GitOps

Use **one** owner for the driver. For a Flux-managed cluster, render the following two
resource sets into the cluster repository. For a Helm-managed cluster, use the next
section instead. Both paths use the same chart, values and admission policies.

The renderer needs Helm 3, curl, tar, sha256sum, jq and Kislyuk yq. It checks the
upstream archive digest and the rendered driver profile. It makes no cluster changes.
Run `infrastructure/kubernetes/test-gitops.sh` with kubectl to check the k0s
profile and exact admission policies after a local Kustomize build.
Run the shared-driver preflight **before the first reconciliation**. Check that no
unprepared Node already has the driver label.

```sh
set -eu
assets=infrastructure/kubernetes
NODE=t430
KUBELET_ROOT="$("$assets/preflight.sh" kubelet-root "$(pgrep -x kubelet)")"
server_version="$(kubectl version -o json | jq -er '.serverVersion.gitVersion')"
kubectl config current-context
kubectl get nodes -l secrethub.dev/csi-node=true
"$assets/preflight.sh" before-install "$NODE"
out="$(mktemp -d)"
"$assets/render-gitops.sh" driver "$server_version" "$KUBELET_ROOT" > "$out/driver.yaml"
"$assets/render-gitops.sh" demo "$NODE" > "$out/demo.yaml"
"$assets/preflight.sh" rendered "$out/driver.yaml" "$KUBELET_ROOT"
```

Register `driver.yaml` in the infrastructure controllers Kustomization and the
optional `demo.yaml` in the dependent infrastructure configs Kustomization. The
first owns the system namespace, CRDs, driver and admission policies. The second
creates the restricted example namespace and ServiceAccount once. For multiple
nodes, render the complete intended list in one invocation, for example
`"$assets/render-gitops.sh" demo t430 ms04 > "$out/demo.yaml"`. Each
`secrethub-reviewer-<node>` gets a separate binding limited to its own Node
and the example namespace. Retain existing node names when expanding a
pruning GitOps installation. Neither file creates a consumer,
an application Secret, a reviewer certificate or a Node label. Do not include the
disposable audit policy in either Kustomization.

After reconciliation, use `kubectl -n secrethub-demo get sa secrethub-example -o jsonpath='{.metadata.uid}'`
for the [Core workload binding](core-operator.md). Once the admission policies
have been type-checked, verify the installation before enabling the first Node.
The DaemonSet stays at zero desired Pods until a prepared Node is labelled.

```sh
"$assets/preflight.sh" before-enable "$KUBELET_ROOT" "secrethub-reviewer-$NODE"
"$assets/test-admission.sh"
```

On the prepared Node, verify the Agent socket and reviewer first, then enable
scheduling and verify the live installation.

```sh
set -eu
sudo test -S /run/secrethub-csi-providers/secrethub.sock
kubectl label node "$NODE" secrethub.dev/csi-node=true
kubectl -n secrethub-csi-system rollout status daemonset/secrethub-csi-driver --timeout=180s
"$assets/preflight.sh" after-install "$KUBELET_ROOT" "secrethub-reviewer-$NODE"
```

For an existing installation, keep the shared driver in place. Repeat host
preparation, Core node binding and the checks above for each added node.
Verify the Node UID using its own reviewer and a reachable API server with a
matching TLS certificate. Only label the node after the host socket is ready.
Pin a test Pod to each prepared node in turn and check both an authorized
mount and a denial. A Ready DaemonSet counts only the nodes matching its
selector. Compare that set with the intended inventory and CSINode registrations.

Follow [Mount and refresh](#mount-and-refresh) after the Core grants and source
are ready. For rollback, drain consumers and audit evidence as described below,
then revert the GitOps registrations in reverse order. Check for other consumers
before pruning the CRDs or namespaces. A rendered installation has no Helm release
to uninstall.

## Install the pinned chart with Helm

Use Helm 3, kubectl, jq, and the jq-based `yq` from the Kislyuk project. Run the following from the repository root. Set `NODE` and `KUBELET_ROOT` to the verified host values. Run the shared-driver check before creating profile resources. Label only nodes prepared with a host Agent and the stable provider directory.

```sh
set -eu
assets=infrastructure/kubernetes
NODE=k0s-node
KUBELET_ROOT=/var/lib/k0s/kubelet
CSI_REV=10cd116be04e012b283c0811618b182b20741e89
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

kubectl config current-context
"$assets/preflight.sh" before-install "$NODE"
kubectl label node "$NODE" secrethub.dev/csi-node=true

curl -fsSL "https://codeload.github.com/kubernetes-sigs/secrets-store-csi-driver/tar.gz/$CSI_REV" \
  -o "$tmp/secrets-store-csi-driver.tar.gz"
tar -xzf "$tmp/secrets-store-csi-driver.tar.gz" -C "$tmp" --strip-components=1
chart="$tmp/charts/secrets-store-csi-driver"

helm lint "$chart" -f "$assets/driver-values.yaml" \
  --set-string "linux.kubeletRootDir=$KUBELET_ROOT"
server_version="$(kubectl version -o json | jq -er '.serverVersion.gitVersion')"
helm template secrethub-csi "$chart" --namespace secrethub-csi-system --include-crds \
  --kube-version "$server_version" -f "$assets/driver-values.yaml" \
  --set-string "linux.kubeletRootDir=$KUBELET_ROOT" > "$tmp/driver.yaml"
"$assets/preflight.sh" rendered "$tmp/driver.yaml" "$KUBELET_ROOT"

kubectl apply -f "$assets/namespaces.yaml"
HELM_DRIVER=configmap helm install secrethub-csi "$chart" --namespace secrethub-csi-system \
  -f "$assets/driver-values.yaml" --set-string "linux.kubeletRootDir=$KUBELET_ROOT"
kubectl wait --for=condition=Established --timeout=90s \
  crd/secretproviderclasses.secrets-store.csi.x-k8s.io
kubectl -n secrethub-csi-system rollout status daemonset/secrethub-csi-driver --timeout=180s

kubectl apply -f "$assets/admission.yaml"
"$assets/preflight.sh" reviewer-rbac "$NODE" | kubectl apply -f -
yq 'select(.kind == "ServiceAccount")' "$assets/workload.yaml" | kubectl apply -f -
kubectl get node "$NODE" -o jsonpath='{.metadata.uid}'
kubectl -n secrethub-demo get serviceaccount secrethub-example -o jsonpath='{.metadata.uid}'
```

The install uses the chart's bundled CRDs and configures the pinned driver v1.6.2, registrar v2.16.0, and liveness sidecar v2.18.0. Helm records its own release metadata in a ConfigMap. The chart mounts the fixed provider directory plus the upstream driver's required kubelet directories. It grants the dedicated `secrethub-csi-system/secrets-store-csi-driver` ServiceAccount no native Secret privileges. The live check evaluates effective RBAC for each namespace with the ServiceAccount and reviewer impersonated, including grants restricted by resource name. It requires an operator identity that can impersonate those subjects and groups.

Once Kubernetes reports the admission policies' type-check status, run the live checks. The admission tests use server-side dry runs with a reference-only example and intentionally invalid volume/class configurations. They require the example ServiceAccount to exist.

```sh
infrastructure/kubernetes/preflight.sh after-install "$KUBELET_ROOT"
infrastructure/kubernetes/test-admission.sh
```

The Pod policy requires all matching CSI volumes to be read-only, excludes `nodePublishSecretRef`, and allows only the class reference in Pod volume attributes. The driver supplies the projected token separately. The class policy admits only the two parameter keys and prevents Secret synchronization. The Agent verifies the live class and strictly parses its JSON projection on each call.

## Mount and refresh

Publish the application data to `apps.kubernetes.demo` through the existing owner socket. Confirm the Core commit before applying `infrastructure/kubernetes/workload.yaml`. Keep values out of the manifest and out of Pod commands, environment variables, annotations, Kubernetes Events, and `kubectl exec` arguments. The example Pod runs as UID 65532 and reads both files in `/mnt/secrethub`.

```sh
kubectl apply -f infrastructure/kubernetes/workload.yaml
kubectl -n secrethub-demo exec secrethub-example -- test -r /mnt/secrethub/credentials.json
kubectl -n secrethub-demo exec secrethub-example -- sh -c 'test ! -w /mnt/secrethub/credentials.json'
```

Use the default `0444` for nonroot consumers and explicit `"0400"` for root consumers. The JSON bundle keeps the selected fields from one source version together. Reopen and reload the bundle after a refresh. Separate opens can span the driver's atomic publication switch, and previously open descriptors can retain the prior generation. Use an ordinary volume mount for rotation.

Use `rotationPollInterval: "0s"` with driver v1.6.2. Its cache checks the target directory's modification time before checking whether a first mount succeeded. With `2m`, a retry after a denied first mount let a Pod start with an empty volume. With `0s`, each kubelet publish calls the provider. In the disposable k0s test rotation took 58.34 seconds. Kubelet scheduling and dependency health determine the interval. A denied refresh retained the previous complete snapshot. Profile, policy or certificate revocation blocks future delivery. Bytes already read by the consumer follow application and credential lifecycle rules.

`secretKeyRef`, `envFrom.secretRef`, and standard Ingress `tls.secretName` require native Kubernetes Secrets. `imagePullSecrets` belongs to the kubelet/container runtime. This profile delivers files to Pod applications.

## Evidence and rollback

Use the disposable test cluster to check both token-bearing audit endpoints after initial Mount and refresh. This query requires that both endpoints were exercised, the catch-all logged at least one other request at RequestResponse level, and every selected token request had Metadata evidence with no request or response body.

```sh
jq -se '
  def review: .objectRef.apiGroup == "authentication.k8s.io" and .objectRef.resource == "tokenreviews";
  def issue: .objectRef.resource == "serviceaccounts" and .objectRef.subresource == "token";
  any(.[]; review) and any(.[]; issue)
  and any(.[]; .level == "RequestResponse")
  and all(.[] | select(review or issue);
    .level == "Metadata" and (has("requestObject") | not) and (has("responseObject") | not))
' /path/to/disposable-apiserver-audit.jsonl >/dev/null
```

Record kubelet root, Kubernetes and k0s versions, kernel, Agent/Core build revision, and Pod `containerStatuses[].imageID` values. Inspect touched API resources, API write evidence, decoded disposable etcd state, and Linux node/log persistence. The provider and mounted generations supply refresh evidence because driver remount errors can be hidden from kubelet's successful status.

The zero-cache profile was rendered and checked with Helm v3.20.1, the exact chart revision above, Kubernetes rendering versions 1.35.4 and 1.36.6, and `/var/lib/k0s/kubelet`. The preflight accepted the intended render and rejected renders with native Secret synchronization, an extra provider directory, or the earlier two-minute cache. To reproduce the Secret-sync rejection, render the same chart with `--set syncSecret.enabled=true`, then run `preflight.sh rendered` on that output. Offline CEL evaluation accepted the reference-only examples and denied the invalid volume/class configurations. The verification record gives the live k0s and systemd results. [Verification record](verification.md)

On the disposable single-node Docker k0s fixture, k0s v1.36.6+k0s.0 and kubelet v1.36.6+k0s used `/var/lib/k0s/kubelet`. The driver was registered on Node `csi-rerun-node` and the DaemonSet reached one ready Pod. Both policies had zero server CEL type warnings. The server-side admission dry runs and live postflight above passed, including effective native Secret permissions for the driver and reviewer in each namespace. The reported image IDs were:

| Container | Observed image digest |
| --- | --- |
| secrets-store | `sha256:939ef17f3840e0902fe5d6d16574bdc2e70636994ca0107f52bb3b9bc67df081` |
| node-driver-registrar | `sha256:ab482308a4921e28a6df09a16ab99a457e9af9641ff44fb1be1a690d07ce8b70` |
| liveness-probe | `sha256:c4cc074199c045dd73ab85f28897e2a32f4d6f38ffdba4f3b13b8007ccbd3570` |

To roll back, remove the example workloads and disable new provider delivery on the Agents. Keep compatible Core available for the remaining v3 journal entries. On each Agent, check runtime `SecretHub.Agent.AccessAudit.Journal.health()` until `pending_v3_events`, `active_v3_reservations`, and `quarantined_v3_events` are all zero. Resolve quarantined evidence and acknowledge it through the compatible Core before downgrading. Uninstall the dedicated release using `HELM_DRIVER=configmap helm uninstall secrethub-csi --namespace secrethub-csi-system`. Review any remaining CSI consumers before removing admission or CRDs. Leave the additive audit migration installed when it protects retained v3 evidence. Core remains the authoritative store throughout.

Use the existing [authorized Agent release console](../operations/access-audit.md) to inspect and recover journal evidence. If the Agent binary will also be downgraded, run `SecretHub.Agent.AccessAudit.Journal.compact()` from that console after all three v3 counters have reached zero. Compaction rewrites the remaining compatible events without the v3 terminal frames.
