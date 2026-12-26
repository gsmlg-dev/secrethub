defmodule SecretHub.Core.PKI.External.Policy do
  @moduledoc false
  use Ecto.Schema

  schema "pki_issuance_policy" do
    field(:mode, :string)
    field(:version, :integer)
    field(:revision, :integer)
    field(:active_request_id, :binary_id)
    field(:environment_id, :string)
    field(:halted, :boolean)
    field(:checkpoint, :string)
  end
end

defmodule SecretHub.Core.PKI.External.Root do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "pki_external_roots" do
    field(:environment_id, :string)
    field(:fingerprint, :string)
    field(:spki_sha256, :string)
    field(:der, :binary)
    field(:crl, :binary)
    field(:crl_number, :integer)
    field(:next_update, :utc_datetime)
    field(:valid_until, :utc_datetime)
    field(:certificate_id, :binary_id)
    timestamps(type: :utc_datetime)
  end
end

defmodule SecretHub.Core.PKI.External.Request do
  @moduledoc false
  use Ecto.Schema
  @primary_key {:id, :binary_id, autogenerate: true}
  schema "pki_intermediate_requests" do
    field(:root_id, :binary_id)
    field(:certificate_id, :binary_id)
    field(:state, :string)
    field(:bundle, :binary)
    field(:digest, :string)
    field(:spki_sha256, :string)
    field(:key_ciphertext, :binary, redact: true)
    field(:expires_at, :utc_datetime)
    field(:validity_limit, :utc_datetime)
    field(:der, :binary)
    field(:serial, :string)
    field(:response_digest, :string)
    timestamps(type: :utc_datetime)
  end
end
