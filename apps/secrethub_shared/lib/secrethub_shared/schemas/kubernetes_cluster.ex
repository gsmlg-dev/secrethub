defmodule SecretHub.Shared.Schemas.KubernetesCluster do
  @moduledoc "An operator-managed Kubernetes cluster identity."
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:id, :binary_id, autogenerate: false}
  schema "kubernetes_clusters" do
    field(:name, :string)
    field(:enabled, :boolean, default: true)
    field(:revision, :integer, default: 1, read_after_writes: true)
    timestamps(type: :utc_datetime_usec)
  end

  def changeset(cluster, attrs) do
    fields = if cluster.id, do: [:name, :enabled], else: [:id, :name, :enabled]

    cluster
    |> cast(attrs, fields)
    |> validate_required([:id, :name, :enabled])
    |> validate_length(:name, min: 1, max: 128, count: :bytes)
    |> validate_format(:name, ~r/\A[^\p{Cc}]+\z/u)
    |> unique_constraint(:id, name: :kubernetes_clusters_pkey)
  end
end
