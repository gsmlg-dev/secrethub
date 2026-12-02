# Disposable k0s qualification

Run this procedure on a new isolated Linux k0s fixture. Run the existing NixOS Agent service on the participating host and install the pinned driver once. Use etcd storage without envelope encryption in this disposable fixture so that native storage encoding can be examined. The deployment instructions cover the driver, admission, reviewer RBAC, and actual kubelet root. Configure the API audit policy with `infrastructure/kubernetes/audit-policy.yaml` before starting the fixture API server. Set the audit log path on that server and preserve the Metadata exceptions ahead of the RequestResponse catch-all. [Deployment instructions](deployment.md)

Wait for the test Agent to enroll and connect. Create Core bindings using [the operator API](core-operator.md). Give the fixture Agent read, `secret_write`, and `secret_delete` on `apps.kubernetes.demo`, and give the `secrethub-demo/secrethub-example` workload an explicit read grant for that path. Leave the namespace's `default` ServiceAccount unbound. The runner creates and deletes a fresh source at `apps.kubernetes.demo`. Confirm the disposable source is absent before the run. Install the example ServiceAccount and SecretProviderClass. The runner starts its own isolated Pods and uses the same file projection as the example.

Record the k0s version and the kubelet's effective root directory from the fixture host. Read the running kubelet's command line and the generated k0s config where the root flag originates. Compare the registrar's `--kubelet-registration-path` and the driver hostPaths with this root. Select the exact kubeconfig and context for this disposable API. The runner's Kubernetes credentials are for fixture operation and inspection. The Agent receives only its separate reviewer credentials.

## Check the candidate Agent's reviewer transport

Run the candidate Agent release in a separate `eval` process from the repository root. Supply the normal fixture Agent runtime configuration and a writable fixture `RELEASE_TMP`. Use the same API endpoint, Node identity and credential files as the service. This probe loads the release's actual HTTP client, makes one authenticated GET on the registered Node, and checks its UID. It prints only the result and HTTP package version. The full mount below also exercises TokenReview and Core authorization.

```bash
# Nix removes the build-time release cookie. The packaged service also runs without distribution.
RELEASE_DISTRIBUTION=none RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)" \
"$candidate_agent_release/bin/secrethub_agent" eval \
  'Code.eval_file("scripts/kubernetes/probe-reviewer.exs")' \
  "$fixture_api_endpoint" "$fixture_cluster_id" "$fixture_node" "$fixture_node_uid" \
  "$fixture_api_ca_file" "$fixture_reviewer_cert_file" "$fixture_reviewer_key_file"
```

## Capture redacted evidence

On the disposable fixture host, build the decoder with Go 1.26 and verify the pinned scheme can decode native Kubernetes protobuf as well as JSON. Choose etcd CLI and server binaries compatible with the fixture's etcd version. For k0s, inspect the kube-apiserver's effective `--etcd-servers`, `--etcd-cafile`, `--etcd-certfile`, `--etcd-keyfile`, and `--etcd-prefix` flags to identify the fixture endpoint, trust material, and storage prefix. Use the fixture operator's authorized etcd client certificate and key. Do not copy those files into the repository.

```bash
repo=$(pwd)
tmp=$(mktemp -d)
(cd scripts/kubernetes/etcd-decode && go test ./... && go build -o "$tmp/etcd-decode" .)

export SECRET_HUB_CSI_ETCD_ENDPOINT="$fixture_etcd_endpoint"
export SECRET_HUB_CSI_ETCD_CA="$fixture_etcd_ca"
export SECRET_HUB_CSI_ETCD_CERT="$fixture_etcd_client_cert"
export SECRET_HUB_CSI_ETCD_KEY="$fixture_etcd_client_key"
# Set SECRET_HUB_CSI_ETCD_PREFIX too if --etcd-prefix differs from /registry.

python3 scripts/kubernetes/qualify.py \
  --disposable confirmed \
  --kubeconfig "$fixture_kubeconfig" --context "$fixture_context" \
  --node "$fixture_node" --kubelet-root "$observed_kubelet_root" \
  --k0s-version "$observed_k0s_version" --secrethub-revision "$tested_revision" \
  --owner-socket "$fixture_agent_owner_socket" --reviewer-outage \
  --audit-log "$fixture_api_audit_log" \
  --persistent-path "$fixture_agent_state" \
  --persistent-path "$fixture_node_logs" \
  --persistent-path "$fixture_api_audit_log" \
  --journal-unit "$fixture_agent_unit" --journal-since "$fixture_start_epoch" \
  --node-process "$fixture_agent_pid" --node-process "$fixture_driver_pid" \
  --node-process "$fixture_core_pid" \
  --snapshot-command "$repo/scripts/kubernetes/capture-etcd-snapshot.sh" \
  --etcd-decoder "$tmp/etcd-decode" > "$tmp/qualification.json"
```

Run from the host with access to the private Agent owner socket and the node evidence paths. For a disposable Docker-hosted k0s controller, export `SECRET_HUB_CSI_ETCD_CONTAINER` with its container name and use the endpoint and credential paths inside the container. Use the upstream static `etcdctl` binary for the controller's architecture. The capture script stages that public binary in container `/tmp`, writes the snapshot in container `/dev/shm`, and removes both on exit. Include exported Core, Agent, runtime, and driver log material among the inspected paths when logs are managed by journald or the container runtime. Keep those captures private and temporary. The runner emits only gate outcomes, counts, versions, and timings. It compares files in local process memory after `kubectl exec` runs a fixed `cat` command. Tokens and canaries never appear in subprocess arguments or manifests. The temporary snapshot and its restored etcd database use an owner-controlled directory on `/dev/shm` and are removed after scanning. The restored server listens only on disposable loopback ports and is stopped when the capture ends. Do not invoke `capture-etcd-snapshot.sh` or the decoder with stdout directed to a terminal or persistent file.

The runner exercises the owner-socket CAS race, same-value version preservation, nonroot read-only tmpfs, mounted bundle generations, native Secret admission and RBAC, an unbound live ServiceAccount denial, broad resource inventory, Metadata-only token audit, and decoded etcd inspection. A single non-TTY reader reopens the JSON bundle every 50 ms from before the CAS through the Pod status check. It rejects partial, mixed, losing, and reverted generations. After a successful rotation the report gives the time to the first complete new bundle, sample counts, and the longest sampling gap. The measured interval depends on kubelet republish timing.

The default `source_and_pod_recreation` gate runs after verified rotation. The runner deletes the Pod and source, publishes a fresh canary at the same source path, and recreates the Pod with the same name. It checks that the Pod has a new UID and reads the new bundle. It accepts a mounted status only for the current Pod UID and selected SecretProviderClass, then checks that the source version returned to `v1` while the path revision advanced beyond the rotated generation.

The `--reviewer-outage` experiment requires the dedicated fixture's single-user ClusterRoleBinding. After a successful recreated mount, the runner temporarily removes that reviewer's grant, confirms TokenReview is denied, and publishes another generation through the owner socket. It checks for a fresh Pod's `FailedMount` event and the existing Pod's masked provider failure in the driver log while sampling the existing bytes. It restores the grant conditionally, then waits for both Pods to read the new version. The runner refuses to overwrite a concurrent grant change. If it is killed during the experiment, inspect the dedicated ClusterRoleBinding's `secrethub.dev/qualification-outage` annotation and restore its original reviewer subject using the fixture RBAC manifest before retrying.

The node scan covers the supplied paths. Record `fixture_start_epoch=$(date +%s)` before starting the fixture units. The journal scan covers the current boot from that timestamp through the run and checks each selected unit independently, including binary journal messages. Include the Core log file when its unit appends stdout to a file. Swap and core-dump checks use the supplied host process IDs for the Agent, driver, and Core. Collect the actual driver PID from the node runtime and translate container PIDs to host PIDs where required. A host with active swap requires a cgroup v2 swap limit and current allocation of zero for those processes. Inventory requires permission to list the discovered resources. Unsupported or encrypted storage encoding leaves the decoded snapshot gate `BLOCKED`.

## Fault and lifecycle acceptance

Use the release matrix for the remaining experiments on the same isolated fixture. For the lifecycle checks, run the following from the repository root in a root shell on the disposable host with `grpcurl` and `jq` available. Set `fixture_driver_pod` to the driver Pod on the selected Node and use the host PID of its `secrets-store` process as `fixture_driver_pid`. The provider probe opens the socket through that process's mounted view. [Release acceptance matrix](secrethub-kubernetes-goal.md#release-acceptance-matrix)

```bash
set -euo pipefail
provider_dir=/run/secrethub-csi-providers
driver_provider_dir="/proc/$fixture_driver_pid/root$provider_dir"

driver_identity() {
  kubectl --kubeconfig "$fixture_kubeconfig" --context "$fixture_context" --request-timeout=15s \
    -n secrethub-csi-system get pod "$fixture_driver_pod" -o json |
    jq -er '.metadata.uid as $uid | .status.containerStatuses[]
      | select(.name == "secrets-store") | [$uid, .containerID, .restartCount]
      | select(all(.[]; . != null)) | @tsv'
}

check_provider_directory() {
  test "$(driver_identity)" = "$original_driver" &&
    test "$(stat -Lc '%d:%i' "$provider_dir")" = "$original_directory" &&
    test "$(stat -Lc '%d:%i' "$driver_provider_dir")" = "$original_directory"
}

probe_provider() {
  grpcurl -max-time 2 -plaintext -import-path apps/secrethub_agent/priv/kubernetes \
    -proto service.proto -d '{"version":"v1alpha1"}' \
    "unix:$driver_provider_dir/secrethub.sock" v1alpha1.CSIDriverProvider/Version |
    jq -e '.runtimeName == "secrethub" and .version == "v1alpha1"' >/dev/null
}

wait_for_provider() {
  local attempt
  for ((attempt = 0; attempt < 30; attempt++)); do
    if probe_provider 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}

original_driver=$(driver_identity)
original_directory=$(stat -Lc '%d:%i' "$provider_dir")
check_provider_directory
probe_provider
test "$(systemctl show --property=LimitCORE --value "$fixture_agent_unit")" = 0
awk '/^Max core file size / { found=1; valid=($5 == 0 && $6 == 0) }
  END { exit !(found && valid) }' "/proc/$fixture_driver_pid/limits"
```

Run `systemctl restart "$fixture_agent_unit"`, then `wait_for_provider` and `check_provider_directory`. Run the qualification runner and preserve its redacted report for the new mount and refresh. Refresh the Agent PID argument from `systemctl show --property=MainPID --value "$fixture_agent_unit"` before running it. Next run `systemctl stop "$fixture_agent_unit"`, confirm `check_provider_directory` succeeds and `probe_provider` fails, then run `systemctl start "$fixture_agent_unit"`. Repeat the same recovery checks and qualification run. Keep the original driver identity and directory reference across all phases. Record the directory identity and driver restart count with both reports. Node and container logs must show only bounded failure classifications.

For refresh denial, publish a new disposable generation while the current Pod reads the previous one. Disable the exact workload binding through management and wait for the provider `binding_denied` observation after a republish. Compare the still-mounted bytes with the previous generation inside a local harness. A fresh Pod using the same binding must fail to mount. Re-enable the binding only after inspecting the two outcomes, then observe the next successfully published generation. Repeat with sealed Core, unavailable audit, a revoked Agent, and reviewer/API failure using the corresponding isolated controls. For the lost Core acknowledgment, drop the Agent's response only after the Core audit transaction commits, verify `UNCONFIRMED` on the owner socket, and explicitly reconcile the authoritative version before any mutation. A discarded client response alone is a different experiment.

### Reproducing the Core fault observations

Use one disposable source and one fault at a time. Record the first exact bundle and its `vN:rM` status. Publish a second generation with the expected version, verify that the original Pod still reads the first one, then activate the fault. If kubelet already published the candidate, discard that attempt. Wait for the driver to log the existing Pod’s `isRemountRequest=true` failure and for a separate fresh Pod to report `FailedMount` while Pending. Compare the existing bundle and version throughout. Restore the dependency, then require both Pods to read the second generation and report its version. The private fixture used the following controls. [Redacted fault reports](evidence/core-faults.json)

| Condition | Fixture control and observed result |
| --- | --- |
| Agent and workload policies | Remove `read` from each policy separately. Both paths reported `permission_denied`. Restore the exact prior policy before the next experiment. |
| Workload binding | Disable the fixture binding by ID through Core and re-enable it after both paths report `binding_denied`. |
| Checked audit | Make `access_audit_events` unavailable in the disposable database by temporarily renaming it. Restore its original name after both CSI calls report `audit_unavailable`. |
| Core unavailable | Pause the fixture Core process and resume the same PID. During the pause the provider reported `core_unavailable`. |
| Certificate state | Mark only the fixture Agent’s current certificate row revoked. The runtime heartbeat disconnected. Mount and remount returned `core_unavailable`. Restore the exact test row and allow the Agent to reconnect. This reversible database fault exercised the runtime check. An operator’s permanent certificate revocation follows the normal PKI procedure. |
| Vault sealed | Manual `seal/0` is intentionally a no-op. Use a disposable Vault that has actually lost its in-memory key, confirm `VAULT_SEALED` on the owner route, then verify both provider calls return `sealed`. Restore access with that fixture’s normal threshold unseal. The recorded run induced a durable validation failure and restored the exact metadata before testing the sealed state. |

## Root-only file permissions

Run this check after successful initial delivery. The regular qualification Pod verifies `0444` as UID 65532. For `0400`, use a new Baseline namespace on the disposable fixture and retain Restricted admission on `secrethub-demo`. Run from the repository root with the jq-based `yq` used by the deployment guide.

```bash
set -euo pipefail
root_namespace=secrethub-root-mode-check
fixture_kubectl() {
  kubectl --kubeconfig "$fixture_kubeconfig" --context "$fixture_context" "$@"
}
fixture_kubectl create namespace "$root_namespace" --dry-run=client -o json |
  jq '.metadata.labels["pod-security.kubernetes.io/enforce"] = "baseline"' |
  fixture_kubectl create -f -
fixture_kubectl -n "$root_namespace" create serviceaccount secrethub-example
infrastructure/kubernetes/preflight.sh reviewer-rbac "$fixture_node" "$root_namespace" \
  "${fixture_reviewer_username:-secrethub-reviewer}" |
  yq -y 'select(.kind == "Role" or .kind == "RoleBinding")' |
  fixture_kubectl create -f -
fixture_kubectl -n "$root_namespace" get serviceaccount secrethub-example \
  -o jsonpath='{.metadata.uid}'
```

Bind the returned ServiceAccount UID and the new namespace through Core, with read access to `apps.kubernetes.demo`. Publish a nonempty disposable generation at that path through the owner socket. Use the isolated fixture path, confirm it is absent before publication, and keep the ACK's version for cleanup. The following mounts the same volume in a root and a nonroot container. The commands only return exit statuses and keep mounted contents inside the container.

```bash
yq -y --arg ns "$root_namespace" --arg node "$fixture_node" '
  select(.kind == "SecretProviderClass" or .kind == "Pod")
  | .metadata.namespace = $ns
  | if .kind == "SecretProviderClass" then
      .spec.parameters.objects |= (fromjson | map(.files[].fileMode = "0400") | tojson)
    else
      del(.spec.nodeSelector, .spec.securityContext.runAsNonRoot)
      | .spec.nodeName = $node
      | .spec.containers = [
          (.spec.containers[0] | .name = "root" |
            .securityContext += {runAsUser: 0, runAsGroup: 0}),
          (.spec.containers[0] | .name = "nonroot" | .securityContext.runAsNonRoot = true)
        ]
    end
' infrastructure/kubernetes/workload.yaml | fixture_kubectl create -f -
fixture_kubectl -n "$root_namespace" wait --for=condition=Ready --timeout=240s pod/secrethub-example
fixture_kubectl -n "$root_namespace" exec secrethub-example -c root -- sh -ec '
  p=/mnt/secrethub/credentials.json
  test "$(id -u)" = 0
  test "$(stat -Lc "%u:%a" "$p")" = 0:400
  test -s "$p"
  cat "$p" >/dev/null
  if touch /mnt/secrethub/write-probe >/dev/null 2>&1; then exit 1; fi
  test ! -e /run/secrethub-agent
  test ! -e /run/secrethub-csi-providers
'
fixture_kubectl -n "$root_namespace" exec secrethub-example -c nonroot -- sh -ec '
  p=/mnt/secrethub/credentials.json
  test "$(id -u)" = 65532
  test "$(stat -Lc "%u:%a" "$p")" = 0:400
  ! cat "$p" >/dev/null 2>&1
'
```

Disable the test workload binding. Remove its test-only policy using the Core operator procedure, delete the fixture namespace, and delete the disposable source through the owner socket using the recorded version. Treat an unconfirmed mutation as unresolved and reconcile it before any retry. [Core operator procedure](core-operator.md)

## Observed disposable fixture

On k0s v1.36.6+k0s.0 with kubelet root `/var/lib/k0s/kubelet`, the assembled host Agent using `http_fetch` 1.0.1 and the dedicated v1.6.2 driver passed all 20 checks in the command above. The upstream TLS client fix restored mandatory reviewer mTLS with Go TLS 1.3. The registered Node GET succeeded through the Agent’s own client. [Redacted qualification report](evidence/k0s-qualification.json) · [Upstream TLS fix](https://github.com/gsmlg-dev/http_fetch/issues/175)

| Experiment | Observation |
| --- | --- |
| First mount and rotation | The exact JSON and text bytes reached a UID 65532 consumer on read-only tmpfs. The bundle advanced from `v1:r17` to `v2:r18` after 58.34 seconds. All 1,076 sampled reads matched complete generations, with a maximum sampling gap of 65 ms. |
| Source and Pod recreation | The same source and Pod names produced a new Pod UID, fresh bytes and `v1:r21`. |
| Same-name identity replacement | Recreating the ServiceAccount produced a new UID, a Core `binding_denied` decision and zero mounted files. Re-registering the Node with its original name while retaining the old binding yielded `Unauthenticated / invalid_workload` and a Pending Pod with no files. The API server and etcd processes stayed up. |
| Reviewer 403 and recovery | A fresh Pod remained Pending with `FailedMount`. The existing Pod retained exact `v1:r21` across 43 reads and the driver logged the denied remount. Restoring only the reviewer grant delivered `v2:r22` to both Pods. |
| Kubernetes API unavailable | With only the reviewer endpoint unreachable, the owner could still publish. New and repeat provider calls returned `kubernetes_unavailable`. The fresh Pod stayed Pending and the existing one retained `v1:r72` for 30 sampled reads. Both received `v2:r73` after the endpoint was restored. |
| Kubernetes persistence | Scans covered 695 API objects, 523 restored and decoded etcd records, and API audit including 566 RequestResponse writes. All 35 TokenReviews and four TokenRequests were Metadata only. No application canary or workload JWT was found. |
| Node persistence | Scans covered 20 persistent files and 14 Agent journal records. Agent, Core and driver each had zero effective swap allowance and zero core-dump limits. |
| Permissions | A separate root-mode test confirmed that UID 0 read a root-owned `0400` projection on a read-only mount. UID 65532 could inspect its mode and could not read it. Both checks used the original private socket isolation. |

The first experiment used the proposed two-minute driver cache and measured a 155.11-second rotation. After a denied first publish, a kubelet retry on a recently created empty directory could report success and start the Pod. Driver v1.6.2 checks the directory mtime before verifying the mount or its contents. The supported profile uses `0s` and its installation preflight rejects the earlier configuration. The driver still waits for kubelet republish, and the observed times are specific to this fixture. [Pinned driver publish logic](https://github.com/kubernetes-sigs/secrets-store-csi-driver/blob/10cd116be04e012b283c0811618b182b20741e89/pkg/secrets-store/nodeserver.go#L129-L145)

See the verification record for tested Core faults, service lifecycle and compatibility. [Verification record](verification.md)
