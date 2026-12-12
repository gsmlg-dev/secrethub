defmodule SecretHub.Shared.Schemas.OpenVPNAuthority do
  @moduledoc "VPN issuer material is private to Core; output_secret_id contains only server material."
  use Ecto.Schema

  @primary_key {:id, :string, autogenerate: false}
  schema "openvpn_authorities" do
    field(:server_name, :string)
    field(:port, :integer)
    field(:ca_certificate, :string)
    field(:crl, :string)
    field(:encrypted_issuer, :binary, redact: true)
    field(:output_secret_id, :binary_id)
    timestamps(type: :utc_datetime)
  end
end
