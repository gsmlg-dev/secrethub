defmodule SecretHub.Core.KubernetesWorkloadPrincipal do
  @moduledoc "A workload asserted by the currently bound, authenticated host Agent."

  @enforce_keys [
    :agent_id,
    :cluster_id,
    :node_uid,
    :namespace,
    :service_account_uid,
    :pod_uid,
    :binding_id,
    :binding_revision
  ]
  defstruct @enforce_keys
end
