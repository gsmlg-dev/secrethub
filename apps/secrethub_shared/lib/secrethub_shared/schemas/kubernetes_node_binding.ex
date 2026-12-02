defmodule SecretHub.Shared.Schemas.KubernetesNodeBinding do
  @moduledoc "An exact delegation from a Kubernetes node to an enrolled host Agent."
  use Ecto.Schema
  import Ecto.Changeset
  alias SecretHub.Shared.Kubernetes.WorkloadRequest

  @primary_key {:id, :binary_id, autogenerate: true}
  schema "kubernetes_node_bindings" do
    field(:cluster_id, :binary_id)
    field(:agent_id, :binary_id)
    field(:node_name, :string)
    field(:node_uid, :string)
    field(:enabled, :boolean, default: true)
    field(:revision, :integer, default: 1, read_after_writes: true)
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(node, attrs) do
    node
    |> cast(attrs, [:cluster_id, :agent_id, :node_name, :node_uid, :enabled])
    |> validate_required([:cluster_id, :agent_id, :node_name, :node_uid, :enabled])
    |> validate_change(:node_name, identity_validator(&WorkloadRequest.node_name?/1))
    |> validate_change(:node_uid, identity_validator(&WorkloadRequest.uid?/1))
    |> foreign_key_constraint(:cluster_id)
    |> foreign_key_constraint(:agent_id)
    |> unique_constraint(:agent_id)
    |> unique_constraint([:cluster_id, :node_name])
    |> unique_constraint([:cluster_id, :node_uid])
  end

  defp identity_validator(valid?) do
    fn field, value ->
      if valid?.(value), do: [], else: [{field, "is not a valid Kubernetes identity"}]
    end
  end
end
