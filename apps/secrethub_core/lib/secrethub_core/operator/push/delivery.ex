defmodule SecretHub.Core.Operator.Push.Delivery do
  @moduledoc false
  use Ecto.Schema

  @primary_key {:id, :binary_id, autogenerate: true}
  schema "operator_notifications" do
    field(:kind, :string)
    field(:subject_id, :binary_id)
    field(:generation, :integer)
    field(:device_id, :binary_id)
    field(:device_version, :integer)
    field(:endpoint_revision, :binary_id)
    field(:state, :string, default: "queued")
    field(:attempts, :integer, default: 0)
    field(:lease_id, :binary_id)
    field(:next_at, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end
