#!/usr/bin/env bash
set -euo pipefail
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

kube() { kubectl --request-timeout=10s "$@"; }
class="$(yq -c 'select(.kind == "SecretProviderClass")' "$here/workload.yaml")"
pod="$(yq -c 'select(.kind == "Pod")' "$here/workload.yaml")"

rename_probe() { jq -c '.metadata.name = "secrethub-admission-probe"'; }
dry_create() { kube create --dry-run=server -f - -o name; }

expect_deny() {
  local expected="$1" outcome
  if outcome="$(dry_create 2>&1)"; then
    printf '%s\n' 'Admission probe was unexpectedly accepted.' >&2
    exit 1
  fi
  [[ "$outcome" == *"$expected"* ]] || {
    printf '%s\n' 'Admission probe failed before reaching the expected policy.' >&2
    exit 1
  }
}

printf '%s\n' "$class" | rename_probe | dry_create >/dev/null
printf '%s\n' "$pod" | rename_probe | dry_create >/dev/null

printf '%s\n' "$class" | rename_probe |
  jq -c '.spec.secretObjects = [{secretName:"secrethub-disallowed-output",
    type:"Opaque", data:[{key:"username",objectName:"username"}]}]' |
  expect_deny secrethub-reference-only-class

printf '%s\n' "$class" | rename_probe |
  jq -c '.spec.parameters.clientCertificate = "fixture-unsupported-parameter"' |
  expect_deny secrethub-reference-only-class

printf '%s\n' "$pod" | rename_probe |
  jq -c '.spec.volumes += [(.spec.volumes[0] | .name = "second" | .csi.readOnly = false)]' |
  expect_deny secrethub-read-only-volumes

printf '%s\n' "$pod" | rename_probe |
  jq -c '.spec.volumes += [(.spec.volumes[0] | .name = "second"
    | .csi.nodePublishSecretRef.name = "secrethub-disallowed-source")]' |
  expect_deny secrethub-read-only-volumes

printf '%s\n' "$pod" | rename_probe |
  jq -c '.spec.volumes[0].csi.volumeAttributes["csi.storage.k8s.io/serviceAccount.tokens"] = "{}"' |
  expect_deny secrethub-read-only-volumes

printf '%s\n' 'Server-side dry runs accepted reference-only examples and denied all forbidden CSI configurations.'
