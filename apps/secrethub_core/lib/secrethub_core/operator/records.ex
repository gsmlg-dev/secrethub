defmodule SecretHub.Core.Operator.Pair do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "operator_pairs" do
    field(:environment_id, :string)
    field(:nonce, :string)
    field(:invitation_sha256, :string)
    field(:origin, :string)
    field(:root_sha256, :string)
    field(:state, :string)
    field(:expires_at, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end

defmodule SecretHub.Core.Operator.Device do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "operator_devices" do
    field(:pair_id, :binary_id)
    field(:environment_id, :string)
    field(:label, :string)
    field(:state, :string)
    field(:device_version, :integer)
    field(:push_generation, :integer, default: 0)
    field(:capabilities, {:array, :string})
    field(:leaf_sha256, :string)
    field(:issuer_sha256, :string)
    field(:kt_sha256, :string)
    field(:key_id, :string)
    field(:ka_spki, :binary)
    field(:not_before, :utc_datetime)
    field(:not_after, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end

defmodule SecretHub.Core.Operator.Operation do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "operator_operations" do
    field(:device_id, :binary_id)
    field(:device_version, :integer)
    field(:client_operation_id, :binary_id)
    field(:action, :string)
    field(:signing_hash, :binary)
    field(:state, :string)
    field(:result, :string)
    field(:expires_at, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end
