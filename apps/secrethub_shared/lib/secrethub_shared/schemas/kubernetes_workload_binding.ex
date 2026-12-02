defmodule SecretHub.Shared.Schemas.KubernetesWorkloadBinding do
  @moduledoc "The exact Kubernetes ServiceAccount identity used as a read-policy subject."
  use Ecto.Schema
  import Ecto.Changeset
  alias SecretHub.Shared.Kubernetes.WorkloadRequest

  @primary_key {:id, :binary_id, autogenerate: true}
  schema "kubernetes_workload_bindings" do
    field(:cluster_id, :binary_id)
    field(:namespace, :string)
    field(:service_account_name, :string)
    field(:service_account_uid, :string)
    field(:enabled, :boolean, default: true)
    field(:revision, :integer, default: 1, read_after_writes: true)
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(workload, attrs) do
    workload
    |> cast(attrs, [
      :cluster_id,
      :namespace,
      :service_account_name,
      :service_account_uid,
      :enabled
    ])
    |> validate_required([
      :cluster_id,
      :namespace,
      :service_account_name,
      :service_account_uid,
      :enabled
    ])
    |> validate_change(:namespace, identity_validator(&WorkloadRequest.namespace?/1))
    |> validate_change(
      :service_account_name,
      identity_validator(&WorkloadRequest.service_account_name?/1)
    )
    |> validate_change(:service_account_uid, identity_validator(&WorkloadRequest.uid?/1))
    |> foreign_key_constraint(:cluster_id)
    |> unique_constraint(:service_account_uid, name: :kubernetes_workload_identity)
  end

  def subject(id), do: "kubernetes_workload:" <> id

  defp identity_validator(valid?) do
    fn field, value ->
      if valid?.(value), do: [], else: [{field, "is not a valid Kubernetes identity"}]
    end
  end
end
