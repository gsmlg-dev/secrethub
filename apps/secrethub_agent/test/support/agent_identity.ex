defmodule SecretHub.Agent.TestIdentity do
  @moduledoc false
  alias X509.Certificate.Extension

  def material(agent_id, connect_info) do
    ca_key = X509.PrivateKey.new_ec(:secp256r1)
    ca = X509.Certificate.self_signed(ca_key, "/CN=Test Agent CA", template: :root_ca)
    key = X509.PrivateKey.new_ec(:secp256r1)

    leaf =
      X509.Certificate.new(
        X509.PublicKey.derive(key),
        "/O=SecretHub Agents/CN=#{agent_id}",
        ca,
        ca_key,
        extensions: [
          basic_constraints: Extension.basic_constraints(false),
          key_usage: Extension.key_usage([:digitalSignature]),
          ext_key_usage: Extension.ext_key_usage([:clientAuth]),
          subject_alt_name:
            Extension.subject_alt_name([
              {:uniformResourceIdentifier, to_charlist("urn:secrethub:agent:#{agent_id}")}
            ])
        ]
      )

    pem = X509.Certificate.to_pem(leaf)
    {:ok, parsed} = SecretHub.Shared.Schemas.Certificate.from_pem(pem)

    %{
      agent_id: agent_id,
      certificate_pem: pem,
      private_key_pem: X509.PrivateKey.to_pem(key),
      ca_chain_pem: X509.Certificate.to_pem(ca),
      connect_info: connect_info,
      identity: %{
        "agent_id" => agent_id,
        "enrollment_id" => "enrollment-1",
        "certificate_fingerprint" => parsed.fingerprint,
        "certificate_serial" => parsed.serial_number
      }
    }
  end
end
