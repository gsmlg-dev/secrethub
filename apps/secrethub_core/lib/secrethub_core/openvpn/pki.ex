defmodule SecretHub.Core.OpenVPN.PKI do
  @moduledoc """
  OpenVPN certificate issuance and validation. The VPN authority stays independent
  of the machine and management client CAs. Only canonical PEM enters profiles.
  """

  alias X509.Certificate
  alias X509.Certificate.{Extension, Validity}
  alias X509.{CRL, PrivateKey, PublicKey}

  @client_auth {1, 3, 6, 1, 5, 5, 7, 3, 2}
  @server_auth {1, 3, 6, 1, 5, 5, 7, 3, 1}
  @tls_key ~r/\A(?:\s*\#[^\r\n]*(?:\r?\n))*\s*-----BEGIN OpenVPN Static key V1-----\r?\n((?:[a-fA-F0-9]{32}\r?\n){16})-----END OpenVPN Static key V1-----\s*\z/
  @hostname ~r/\A(?=.{1,253}\z)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z/

  def valid_name?(name), do: is_binary(name) and Regex.match?(~r/\A[A-Za-z0-9_-]{1,64}\z/, name)

  def valid_endpoint?(name, port),
    do:
      is_binary(name) and Regex.match?(@hostname, name) and is_integer(port) and port in 1..65_535

  def generate(name, port) do
    key = PrivateKey.new_ec(:secp256r1)

    ca =
      Certificate.self_signed(key, "/O=SecretHub/CN=SecretHub OpenVPN CA",
        template: :root_ca,
        serial: {:random, 16},
        validity: 3650,
        extensions: [
          basic_constraints: Extension.basic_constraints(true, 0),
          key_usage: Extension.key_usage([:keyCertSign, :cRLSign])
        ]
      )

    with {:ok, {server, server_key}} <- issue(name, ca, key, :serverAuth) do
      authority(%{
        "server_name" => name,
        "port" => port,
        "ca_certificate" => Certificate.to_pem(ca),
        "ca_private_key" => PrivateKey.to_pem(key),
        "server_certificate" => server,
        "server_private_key" => server_key,
        "tls_crypt_key" => static_key(),
        "crl" => sign_crl([], ca, key, 1, DateTime.truncate(DateTime.utc_now(), :second))
      })
    end
  end

  defp static_key do
    bytes = :crypto.strong_rand_bytes(256)
    lines = for <<line::binary-size(16) <- bytes>>, do: Base.encode16(line, case: :lower)

    "-----BEGIN OpenVPN Static key V1-----\n" <>
      Enum.join(lines, "\n") <> "\n-----END OpenVPN Static key V1-----\n"
  end

  def authority(attrs) do
    name = attrs["server_name"]
    port = attrs["port"]

    with true <- valid_endpoint?(name, port),
         {:ok, ca} <- Certificate.from_pem(attrs["ca_certificate"]),
         {:ok, ca_key} <- matching_key(ca, attrs["ca_private_key"], attrs["password"]),
         {:BasicConstraints, true, _} <- extension(ca, :basic_constraints),
         usage when is_list(usage) <- extension(ca, :key_usage),
         true <- :keyCertSign in usage and :cRLSign in usage,
         true <- :public_key.pkix_is_self_signed(ca),
         true <- :public_key.pkix_verify(Certificate.to_der(ca), Certificate.public_key(ca)),
         {:Validity, ca_start, ca_end} <- Certificate.validity(ca),
         true <- current?(X509.DateTime.to_datetime(ca_start), X509.DateTime.to_datetime(ca_end)),
         {:ok, server} <- verified_leaf(attrs["server_certificate"], ca, @server_auth),
         [^name] <- Certificate.subject(server, "CN"),
         {:ok, server_key} <- matching_key(server, attrs["server_private_key"]),
         {:ok, crl} <- CRL.from_pem(attrs["crl"]),
         true <- CRL.valid?(crl, ca),
         true <- full_crl?(crl) and current?(CRL.this_update(crl), CRL.next_update(crl)),
         false <- revoked?(crl, Certificate.serial(server)),
         [_, lines] <- Regex.run(@tls_key, attrs["tls_crypt_key"]) do
      tls_key =
        "-----BEGIN OpenVPN Static key V1-----\n" <>
          String.replace(lines, "\r", "") <>
          "-----END OpenVPN Static key V1-----\n"

      {:ok,
       %{
         server_name: name,
         port: port,
         ca_certificate: Certificate.to_pem(ca),
         ca_private_key: PrivateKey.to_pem(ca_key),
         server_certificate: Certificate.to_pem(server),
         server_private_key: PrivateKey.to_pem(server_key),
         tls_crypt_key: tls_key,
         crl: CRL.to_pem(crl)
       }}
    else
      _ -> {:error, :invalid_authority}
    end
  rescue
    _ -> {:error, :invalid_authority}
  end

  def client(certificate, private_key, ca, crl, passphrase \\ nil) do
    with {:ok, leaf} <- verified_leaf(certificate, ca, @client_auth),
         [name] <- Certificate.subject(leaf, "CN"),
         true <- valid_name?(name),
         {:ok, key} <- client_key(leaf, private_key, passphrase) do
      protected = is_binary(key) && match?([{_, _, {_, _}}], :public_key.pem_decode(key))

      {:ok,
       %{
         name: name,
         certificate: Certificate.to_pem(leaf),
         private_key: key,
         passphrase_protected: protected,
         expires_at: expiry(leaf),
         enabled: !revoked?(crl, Certificate.serial(leaf)),
         serial: Integer.to_string(Certificate.serial(leaf), 16)
       }}
    else
      _ -> {:error, :invalid_client}
    end
  rescue
    _ -> {:error, :invalid_client}
  end

  def issue(name, ca, ca_key, usage) when usage in [:clientAuth, :serverAuth] do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    key = PrivateKey.new_ec(:secp256r1)
    until = Enum.min([DateTime.add(now, 365, :day), expiry(ca)], DateTime)
    {:Validity, not_before, _} = Certificate.validity(ca)
    start = Enum.max([DateTime.add(now, -60), X509.DateTime.to_datetime(not_before)], DateTime)

    if DateTime.compare(start, now) != :gt and DateTime.compare(until, now) == :gt do
      cert =
        Certificate.new(PublicKey.derive(key), "/CN=" <> name, ca, ca_key,
          template: :server,
          serial: {:random, 16},
          validity: Validity.new(start, until),
          extensions: [
            key_usage: Extension.key_usage([:digitalSignature, :keyAgreement]),
            ext_key_usage: Extension.ext_key_usage([usage])
          ]
        )

      {:ok, {Certificate.to_pem(cert), PrivateKey.to_pem(key)}}
    else
      {:error, :authority_expired}
    end
  end

  def refresh_crl(previous, ca, ca_key, revoke_serial \\ nil) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    entries = CRL.list(previous)

    entries =
      if revoke_serial && !revoked?(previous, revoke_serial),
        do: [CRL.Entry.new(revoke_serial, now) | entries],
        else: entries

    number =
      case CRL.extension(previous, :crl_number) do
        nil -> 0
        {:Extension, _, _, der} -> :public_key.der_decode(:CRLNumber, der)
      end

    sign_crl(entries, ca, ca_key, number + 1, now)
  end

  defp sign_crl(entries, ca, ca_key, number, now) do
    CRL.new(entries, ca, ca_key,
      this_update: now,
      next_update: Enum.min([DateTime.add(now, 30, :day), expiry(ca)], DateTime),
      extensions: [crl_number: CRL.Extension.crl_number(number)]
    )
    |> CRL.to_pem()
  end

  def profile(authority, client, key, tls_key) do
    """
    client
    proto udp
    explicit-exit-notify
    remote #{authority.server_name} #{authority.port}
    dev tun
    resolv-retry infinite
    nobind
    persist-key
    persist-tun
    remote-cert-tls server
    verify-x509-name #{authority.server_name} name
    auth SHA256
    auth-nocache
    cipher AES-128-GCM
    data-ciphers AES-128-GCM
    tls-client
    tls-version-min 1.2
    tls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
    ignore-unknown-option block-outside-dns
    setenv opt block-outside-dns
    verb 3
    <ca>
    #{String.trim(authority.ca_certificate)}
    </ca>
    <cert>
    #{String.trim(client.certificate)}
    </cert>
    <key>
    #{String.trim(key)}
    </key>
    <tls-crypt>
    #{String.trim(tls_key)}
    </tls-crypt>
    """
  end

  defp revoked?(crl, serial), do: Enum.any?(CRL.list(crl), &(CRL.Entry.serial(&1) == serial))

  # OpenSSL and OpenVPN accept encrypted PKCS#8 with PBES2. Keep the key
  # passphrase separate from the Vault envelope and out of the stored profile.
  def protect_profile_key(pem, password) when is_binary(password) and byte_size(password) > 0 do
    sha256 = {:"PBKDF2-params_prf", {1, 2, 840, 113_549, 2, 9}, {:asn1_OPENTYPE, <<5, 0>>}}

    kdf =
      {:"PBKDF2-params", {:specified, :crypto.strong_rand_bytes(16)}, 600_000, :asn1_NOVALUE,
       sha256}

    iv = :crypto.strong_rand_bytes(16)

    params =
      {:"PBES2-params", {:"PBES2-params_keyDerivationFunc", {1, 2, 840, 113_549, 1, 5, 12}, kdf},
       {:"PBES2-params_encryptionScheme", {2, 16, 840, 1, 101, 3, 4, 1, 42},
        {:asn1_OPENTYPE, <<4, 16, iv::binary>>}}}

    entry =
      :public_key.pem_entry_encode(
        :PrivateKeyInfo,
        PrivateKey.from_pem!(pem),
        {{~c"AES-256-CBC", params}, :binary.bin_to_list(password)}
      )

    :public_key.pem_encode([entry])
  end

  def covers_revocations?(crl, serials) when is_list(serials) do
    revoked = MapSet.new(CRL.list(crl), &CRL.Entry.serial/1)

    Enum.all?(serials, fn serial ->
      is_binary(serial) and Regex.match?(~r/\A[[:xdigit:]]{1,40}\z/, serial) and
        MapSet.member?(revoked, String.to_integer(serial, 16))
    end)
  end

  def covers_revocations?(_crl, _serials), do: false

  # EasyRSA produces complete issuer-wide CRLs. A delta or partitioned CRL alone
  # cannot preserve the authority's existing revocations during takeover.
  defp full_crl?(crl),
    do:
      Enum.all?(CRL.extensions(crl), fn {:Extension, oid, _, _} ->
        oid in [{2, 5, 29, 20}, {2, 5, 29, 35}]
      end)

  defp verified_leaf(pem, ca, eku) do
    with {:ok, cert} <- Certificate.from_pem(pem),
         true <- :public_key.pkix_is_issuer(cert, ca),
         {:ok, _} <- :public_key.pkix_path_validation(ca, [Certificate.to_der(cert)], []),
         {:BasicConstraints, false, _} <- extension(cert, :basic_constraints),
         usages when is_list(usages) <- extension(cert, :ext_key_usage),
         true <- eku in usages and !(@client_auth in usages and @server_auth in usages) do
      {:ok, cert}
    else
      _ -> {:error, :invalid_certificate}
    end
  end

  defp extension(cert, name) do
    case Certificate.extension(cert, name) do
      {:Extension, _, _, value} -> value
      nil -> nil
    end
  end

  def expiry(cert) do
    {:Validity, _, not_after} = Certificate.validity(cert)
    X509.DateTime.to_datetime(not_after)
  end

  defp current?(start, stop),
    do:
      DateTime.compare(start, DateTime.utc_now()) != :gt and
        DateTime.compare(stop, DateTime.utc_now()) == :gt

  defp client_key(_, nil, _), do: {:ok, nil}

  defp client_key(cert, pem, passphrase) do
    with {:ok, _} <- matching_key(cert, pem, passphrase),
         [entry] <- :public_key.pem_decode(pem) do
      {:ok, :public_key.pem_encode([entry])}
    else
      _ -> {:error, :invalid_private_key}
    end
  end

  defp matching_key(cert, pem, passphrase \\ nil) do
    with {:ok, key} <- PrivateKey.from_pem(pem, password: :binary.bin_to_list(passphrase || "")),
         true <- PublicKey.derive(key) == Certificate.public_key(cert) do
      {:ok, key}
    else
      _ -> {:error, :invalid_private_key}
    end
  end
end
