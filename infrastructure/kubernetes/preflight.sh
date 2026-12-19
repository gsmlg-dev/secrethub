#!/usr/bin/env bash
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
driver_name=secrets-store.csi.k8s.io
driver_namespace=secrethub-csi-system
driver_daemonset=secrethub-csi-driver
driver_account=secrets-store-csi-driver
node_selector=secrethub.dev/csi-node=true

die() { printf '%s\n' "$*" >&2; exit 1; }
kube() { kubectl --request-timeout=10s "$@"; }

check_kubelet_root() {
  local root="$1"
  [[ "$root" =~ ^/[-a-zA-Z0-9_./]+$ && "$root" != */ && "$root/" != */../* &&
     "$root/" != */./* && "$root" != *//* ]] ||
    die 'Supply the canonical absolute kubelet root directory discovered on the node.'
}

find_kubelet_root() {
  local pid="$1" root='' value i
  local -a args
  [[ "$pid" =~ ^[0-9]+$ ]] || die 'Supply the kubelet process PID.'
  mapfile -d '' -t args < "/proc/$pid/cmdline"
  [[ "${args[0]##*/}" == kubelet ]] || die 'The selected process is not kubelet.'

  for ((i = 1; i < ${#args[@]}; i++)); do
    case "${args[i]}" in
      --root-dir=*) value="${args[i]#--root-dir=}" ;;
      --root-dir) i=$((i+1)); value="${args[i]:-}" ;;
      *) continue ;;
    esac
    [[ -z "$root" ]] || die 'The kubelet command line has multiple --root-dir arguments.'
    [[ -n "$value" ]] || die 'The kubelet command line has an empty --root-dir argument.'
    root="$value"
  done

  check_kubelet_root "$root"
  printf '%s\n' "$root"
}

render_reviewer() {
  local node="$1" namespace="${2:-secrethub-demo}" reviewer="${3:-secrethub-reviewer}"
  local label='[a-z0-9]([-a-z0-9]*[a-z0-9])?'
  [[ "${#node}" -le 253 && "$node" =~ ^$label([.]$label)*$ ]] ||
    die 'Supply a valid Kubernetes node name.'
  [[ "${#namespace}" -le 63 && "$namespace" =~ ^$label$ ]] ||
    die 'Supply a valid Kubernetes namespace.'
  [[ "${#reviewer}" -le 63 && "$reviewer" =~ ^$label$ ]] ||
    die 'Supply a reviewer CN that is a Kubernetes DNS label.'
  sed -e "s/{{NODE}}/$node/g" -e "s/{{NAMESPACE}}/$namespace/g" \
    -e "s/{{REVIEWER}}/$reviewer/g" "$here/reviewer-rbac.yaml"
}

driver_daemonsets() {
  kube get daemonsets -A -o json | jq -ce '
    [.items[] | select(any(.spec.template.spec.containers[]?;
      (.image | contains("csi-secrets-store/driver"))
      or any(.args[]?; endswith("/plugins/csi-secrets-store/csi.sock"))))
    | {namespace: .metadata.namespace, name: .metadata.name}]'
}

check_rendered() {
  check_kubelet_root "$2"
  yq -s '.' "$1" | jq -e --arg kubelet_root "$2" -f "$here/driver-profile.jq" >/dev/null ||
    die 'Rendered driver does not meet the pinned SecretHub installation profile.'
  printf '%s\n' 'Rendered driver matches the SecretHub installation profile.'
}

before_install() {
  local driver candidates
  driver="$(kube get csidriver "$driver_name" --ignore-not-found -o name)"
  candidates="$(driver_daemonsets)"
  [[ -z "$driver" && "$candidates" == '[]' ]] ||
    die 'An existing Secrets Store CSI driver was detected. Resolve the shared installation before installing.'
  if [[ "$#" == 1 ]]; then
    kube get node "$1" -o json | jq -e '.metadata.labels["kubernetes.io/os"] == "linux"' >/dev/null ||
      die 'Select a prepared Linux Node.'
  else
    kube get nodes -l "$node_selector" -o json | jq -e '
      (.items | length > 0) and all(.items[]; .metadata.labels["kubernetes.io/os"] == "linux")' >/dev/null ||
      die 'Label the prepared Linux nodes for the SecretHub CSI driver before installing.'
  fi
  printf '%s\n' 'No competing Secrets Store CSI driver was found.'
}

check_no_native_secret_grants() {
  local namespace="$1" user="$2"
  shift 2
  # SSRRs enumerate rules with resourceNames and wildcard verbs. A single
  # cluster-scoped can-i check would miss namespace-specific grants.
  jq -n --arg namespace "$namespace" '
    {apiVersion:"authorization.k8s.io/v1",kind:"SelfSubjectRulesReview",spec:{namespace:$namespace}}
  ' |
    kube --as="$user" "$@" create --raw=/apis/authorization.k8s.io/v1/selfsubjectrulesreviews -f - |
    jq -e '
      .status and (.status.incomplete != true) and ((.status.evaluationError // "") == "")
      and all(.status.resourceRules[]?;
        (any(.apiGroups[]?; . == "" or . == "*")
        and any(.resources[]?; . == "*" or . == "secrets" or startswith("secrets/"))) | not)
    ' >/dev/null ||
    die "Native Secret access or incomplete permission evidence for $user in namespace $namespace."
}

check_admission() {
  local name="$1" intended
  intended="$(yq -c 'select(.kind == "ValidatingAdmissionPolicy")' "$here/admission.yaml" |
    jq -ce --arg name "$name" 'select(.metadata.name == $name) | .spec')"
  kube get validatingadmissionpolicy "$name" -o json | jq -e --argjson intended "$intended" '
    .spec.failurePolicy == "Fail" and .status.typeChecking != null
    and .status.observedGeneration == .metadata.generation
    and ((.status.typeChecking.expressionWarnings // []) | length == 0)
    and .spec.validations == $intended.validations
    and (.spec.matchConditions // []) == ($intended.matchConditions // [])
    and (.spec.matchConstraints.resourceRules | map(del(.scope)))
      == $intended.matchConstraints.resourceRules
    and all(.spec.matchConstraints.resourceRules[]; (.scope // "*") == "*")
    and (.spec.matchConstraints.namespaceSelector // {}) == {}
    and (.spec.matchConstraints.objectSelector // {}) == {}
    and (.spec.matchConstraints.excludeResourceRules // []) == []' >/dev/null ||
    die 'Admission policy differs, is unevaluated, or has CEL type warnings.'
  kube get validatingadmissionpolicybinding "$name" -o json | jq -e --arg name "$name" '
    .spec.policyName == $name and .spec.validationActions == ["Deny"]
    and (.spec.matchResources.namespaceSelector // {}) == {}
    and (.spec.matchResources.objectSelector // {}) == {}
    and (.spec.matchResources.resourceRules // []) == []
    and (.spec.matchResources.excludeResourceRules // []) == []' >/dev/null ||
    die 'Admission policy binding is absent or does not enforce denial.'
}

check_installation() {
  local root="$1" reviewer="$2" namespace namespaces driver candidates
  check_kubelet_root "$root"
  candidates="$(driver_daemonsets)"
  jq -e --arg namespace "$driver_namespace" --arg name "$driver_daemonset" \
    '. == [{namespace:$namespace,name:$name}]' <<< "$candidates" >/dev/null ||
    die 'Expected exactly the dedicated SecretHub driver DaemonSet.'

  {
    kube get csidriver "$driver_name" -o json
    kube -n "$driver_namespace" get daemonset "$driver_daemonset" -o json
    kube -n "$driver_namespace" get serviceaccount "$driver_account" -o json
    kube get clusterrole secretproviderclasses-role -o json
  } | jq -se --arg kubelet_root "$root" -f "$here/driver-profile.jq" >/dev/null ||
    die 'Live driver does not match the pinned SecretHub installation profile.'

  check_admission secrethub-reference-only-class
  check_admission secrethub-read-only-volumes

  driver="system:serviceaccount:$driver_namespace:$driver_account"
  kube --as="$reviewer" --as-group=system:authenticated auth can-i create \
    tokenreviews.authentication.k8s.io --all-namespaces --quiet ||
    die 'The reviewer cannot create TokenReviews.'
  namespaces="$(kube get namespaces -o json | jq -er '.items[].metadata.name')"
  while IFS= read -r namespace; do
    check_no_native_secret_grants "$namespace" "$driver" --as-group=system:authenticated \
      --as-group=system:serviceaccounts --as-group="system:serviceaccounts:$driver_namespace"
    check_no_native_secret_grants "$namespace" "$reviewer" --as-group=system:authenticated
  done <<< "$namespaces"
}

before_enable() {
  check_installation "$1" "${2:-secrethub-reviewer}"
  kube get nodes -l "$node_selector" -o json | jq -e '.items | length == 0' >/dev/null ||
    die 'A Node already has the CSI label. Use after-install to check an active driver.'
  kube -n "$driver_namespace" get daemonset "$driver_daemonset" -o json |
    jq -e '.status.observedGeneration == .metadata.generation
      and .status.desiredNumberScheduled == 0 and .status.currentNumberScheduled == 0
      and .status.numberMisscheduled == 0' >/dev/null ||
    die 'The driver has not reconciled to zero scheduled nodes.'
  kube get csinodes -o json | jq -e --arg driver "$driver_name" \
    'all(.items[].spec.drivers[]?; .name != $driver)' >/dev/null ||
    die 'A kubelet already has a Secrets Store CSI registration.'
  printf '%s\n' 'Driver configuration, admission and permissions verified. No nodes enabled.'
}

after_install() {
  local node_names node
  kube -n "$driver_namespace" get daemonset "$driver_daemonset" -o json |
    jq -e '.status.desiredNumberScheduled > 0
      and .status.numberReady == .status.desiredNumberScheduled
      and .status.updatedNumberScheduled == .status.desiredNumberScheduled' >/dev/null ||
    die 'The driver must be active and ready on at least one prepared node.'
  check_installation "$1" "${2:-secrethub-reviewer}"
  node_names="$(kube get nodes -l "$node_selector" -o json | jq -er '.items[].metadata.name')"
  while IFS= read -r node; do
    kube get csinode "$node" -o json | jq -e --arg driver "$driver_name" \
      'any(.spec.drivers[]?; .name == $driver)' >/dev/null ||
      die "Kubelet has not registered the driver on $node."
  done <<< "$node_names"
  printf '%s\n' 'Dedicated driver, kubelet registration, admission and native Secret permissions verified.'
}

usage() {
  die 'Usage: preflight.sh kubelet-root PID | reviewer-rbac NODE [NAMESPACE [REVIEWER]] | rendered YAML KUBELET_ROOT | before-install [NODE] | before-enable KUBELET_ROOT [REVIEWER] | after-install KUBELET_ROOT [REVIEWER]'
}

command_name="${1:-}"
[[ -n "$command_name" ]] || usage
shift
case "$command_name" in
  kubelet-root) [[ "$#" == 1 ]] || usage; find_kubelet_root "$@" ;;
  reviewer-rbac) [[ "$#" -ge 1 && "$#" -le 3 ]] || usage; render_reviewer "$@" ;;
  rendered) [[ "$#" == 2 ]] || usage; check_rendered "$@" ;;
  before-install) [[ "$#" -le 1 ]] || usage; before_install "$@" ;;
  before-enable) [[ "$#" -ge 1 && "$#" -le 2 ]] || usage; before_enable "$@" ;;
  after-install) [[ "$#" -ge 1 && "$#" -le 2 ]] || usage; after_install "$@" ;;
  *) usage ;;
esac
