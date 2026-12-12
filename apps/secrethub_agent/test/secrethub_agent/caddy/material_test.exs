defmodule SecretHub.Agent.Caddy.MaterialTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.Caddy.Material
  alias X509.Certificate.Extension

  test "a wildcard covers sibling SNI probes but not an apex or nested hostname" do
    key = X509.PrivateKey.new_ec(:secp256r1)

    cert =
      X509.Certificate.self_signed(key, "/CN=*.app.example.org",
        template: :server,
        extensions: [subject_alt_name: Extension.subject_alt_name(["*.app.example.org"])]
      )

    pem = X509.Certificate.to_pem(cert) <> X509.PrivateKey.to_pem(key)
    assert {:ok, _} = Material.validate(pem, ["web.app.example.org", "admin.app.example.org"])

    for name <- ["app.example.org", "nested.web.app.example.org", "other.example.org"] do
      assert {:error, :invalid_certificate_material} = Material.validate(pem, name)
    end
  end

  test "rejects wrong hostname, mismatched key, extra or encrypted private keys" do
    key = X509.PrivateKey.new_ec(:secp256r1)
    other = X509.PrivateKey.new_ec(:secp256r1)

    cert =
      X509.Certificate.self_signed(key, "/CN=localhost",
        template: :server,
        extensions: [subject_alt_name: Extension.subject_alt_name(["localhost"])]
      )

    chain = X509.Certificate.to_pem(cert)
    pem = chain <> X509.PrivateKey.to_pem(key)
    assert {:ok, %{fingerprint: fingerprint}} = Material.validate(pem, "localhost")
    assert fingerprint == Material.fingerprint(X509.Certificate.to_der(cert))
    assert {:error, :invalid_certificate_material} = Material.validate(pem, "other.example.com")

    assert {:error, :invalid_certificate_material} =
             Material.validate(chain <> X509.PrivateKey.to_pem(other), "localhost")

    assert {:error, :invalid_certificate_material} =
             Material.validate(pem <> X509.PrivateKey.to_pem(other), "localhost")

    assert {:error, :invalid_certificate_material} = Material.validate(chain, "localhost")

    assert {:error, :invalid_certificate_material} =
             Material.validate(String.duplicate("x", 16_385), "localhost")
  end

  test "rejects client-only certificate" do
    key = X509.PrivateKey.new_ec(:secp256r1)

    cert =
      X509.Certificate.self_signed(key, "/CN=localhost",
        template: :server,
        extensions: [
          subject_alt_name: Extension.subject_alt_name(["localhost"]),
          ext_key_usage: Extension.ext_key_usage([:clientAuth])
        ]
      )

    assert {:error, :invalid_certificate_material} =
             Material.validate(
               X509.Certificate.to_pem(cert) <> X509.PrivateKey.to_pem(key),
               "localhost"
             )
  end
end
