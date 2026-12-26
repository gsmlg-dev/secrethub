defmodule SecretHub.Core.Operator.Push.Endpoint do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "operator_push_endpoints" do
    field(:device_id, :binary_id)
    field(:revision, :binary_id)
    field(:platform, :string)
    field(:app_id, :string)
    field(:environment, :string)
    field(:token_ciphertext, :binary, redact: true)
    field(:token_sha256, :string, redact: true)
    field(:key_version, :integer)
    field(:disabled_at, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end
