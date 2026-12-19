#!/usr/bin/env bash
# Render the pinned profile for a GitOps controller. This command never contacts the cluster.
set -euo pipefail
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
revision=10cd116be04e012b283c0811618b182b20741e89
digest=e919dfb1ca5814bf4045ebe2a280994128b0e7bc0f1323266fcb80db71fff0d3

usage() {
  echo 'Usage: render-gitops.sh driver KUBE_VERSION KUBELET_ROOT | demo NODE [NODE ...]' >&2
  exit 1
}

case "${1:-}" in
  driver)
    [[ $# == 3 ]] || usage
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --max-time 120 --retry 2 \
      "https://codeload.github.com/kubernetes-sigs/secrets-store-csi-driver/tar.gz/$revision" \
      -o "$tmp/source.tar.gz"
    printf '%s  %s\n' "$digest" "$tmp/source.tar.gz" | sha256sum --check --quiet
    tar -xzf "$tmp/source.tar.gz" -C "$tmp" --strip-components=1 \
      "secrets-store-csi-driver-$revision/charts/secrets-store-csi-driver"
    helm template secrethub-csi "$tmp/charts/secrets-store-csi-driver" \
      --namespace secrethub-csi-system --include-crds --kube-version "$2" \
      -f "$here/driver-values.yaml" --set-string "linux.kubeletRootDir=$3" > "$tmp/driver.yaml"
    "$here/preflight.sh" rendered "$tmp/driver.yaml" "$3" >&2

    echo "# Secrets Store CSI Driver $revision, rendered by SecretHub render-gitops.sh"
    yq -ey 'select(.metadata.name == "secrethub-csi-system")' "$here/namespaces.yaml"
    cat "$tmp/driver.yaml"
    echo '---'
    cat "$here/admission.yaml"
    ;;
  demo)
    shift
    (( $# > 0 )) || usage
    declare -A seen=()
    reviewers=()
    for node in "$@"; do
      rbac="$("$here/preflight.sh" reviewer-rbac "$node" secrethub-demo "secrethub-reviewer-$node")"
      if [[ -n "${seen[$node]:-}" ]]; then
        echo "Duplicate reviewer node: $node" >&2
        exit 1
      fi
      seen[$node]=1
      reviewers+=("$rbac")
    done
    yq -ey 'select(.metadata.name == "secrethub-demo")' "$here/namespaces.yaml"
    printf -- '---\n%s\n' "${reviewers[@]}"
    echo '---'
    # Bind the live ServiceAccount UID before creating any consumer.
    yq -ey 'select(.kind == "ServiceAccount")' "$here/workload.yaml"
    ;;
  *) usage ;;
esac
