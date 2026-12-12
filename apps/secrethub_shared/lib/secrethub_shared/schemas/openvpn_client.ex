defmodule SecretHub.Shared.Schemas.OpenVPNClient do
  @moduledoc "Current OpenVPN identity. Older disabled serials stay in the issuer's signed CRL."
  use Ecto.Schema

  @primary_key {:name, :string, autogenerate: false}
  schema "openvpn_clients" do
    field(:serial, :string)
    field(:certificate, :string)
    field(:encrypted_key, :binary, redact: true)
    field(:enabled, :boolean)
    field(:passphrase_protected, :boolean, default: false)
    field(:expires_at, :utc_datetime)
    timestamps(type: :utc_datetime)
  end
end
