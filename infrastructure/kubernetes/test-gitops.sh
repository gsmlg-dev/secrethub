#!/usr/bin/env bash
# Exercise the k0s render locally, including Kustomize's YAML round trip.
set -euo pipefail
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
root=/var/lib/k0s/kubelet

"$here/render-gitops.sh" driver v1.36.6+k0s "$root" > "$tmp/driver.yaml"
"$here/render-gitops.sh" demo t430 ms04 > "$tmp/demo.yaml"
if "$here/render-gitops.sh" demo t430 t430 > /dev/null 2>&1; then
  echo 'Duplicate node names must be rejected.' >&2
  exit 1
fi
cat > "$tmp/kustomization.yaml" <<'EOF'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [driver.yaml, demo.yaml]
EOF
kubectl kustomize "$tmp" > "$tmp/result.yaml"
"$here/preflight.sh" rendered "$tmp/result.yaml" "$root"

# Folded CEL blocks can acquire extra newlines during Kustomize serialization.
yq -cs 'sort_by(.kind, .metadata.name)' "$here/admission.yaml" > "$tmp/policies.json"
yq -cs '.' "$tmp/result.yaml" | jq -e --slurpfile policies "$tmp/policies.json" '
  (map(select(.kind == "ValidatingAdmissionPolicy" or .kind == "ValidatingAdmissionPolicyBinding"))
    | sort_by(.kind, .metadata.name)) == $policies[0]
  and all(.[]; .kind != "Node" and .kind != "Pod" and .kind != "SecretProviderClass")
  and any(.[]; .kind == "ServiceAccount" and .metadata.namespace == "secrethub-demo"
    and .metadata.name == "secrethub-example" and .automountServiceAccountToken == false)
  and ([.[] | select(.kind == "Namespace" and .metadata.name == "secrethub-demo")] | length == 1)
  and (. as $resources | all(["t430", "ms04"][];
    . as $node | ("secrethub-reviewer-" + $node) as $name |
    ([$resources[] | select(.metadata.name == $name) | .kind] | sort)
      == ["ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"]
    and ([$resources[] | select(.kind == "ClusterRole" and .metadata.name == $name)
      | .rules[] | select(.resources == ["nodes"]) | [.resourceNames, .verbs]] == [[[$node], ["get"]]])
    and all($resources[] | select(.metadata.name == $name and (.kind | endswith("Binding")));
      .roleRef.name == $name and .subjects == [
        {apiGroup:"rbac.authorization.k8s.io", kind:"User", name:$name}
      ])))
' >/dev/null
echo 'Kustomize preserved the admission policies and the restricted demo setup.'
