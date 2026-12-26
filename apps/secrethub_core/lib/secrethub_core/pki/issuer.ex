defmodule SecretHub.Core.PKI.Issuer do
  @moduledoc """
  Agent certificate issuance from approved CSRs.
  """

  alias SecretHub.Core.PKI.{CA, CSR, IssuancePolicy, RootCA}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption
  alias SecretHub.Shared.Schemas.Certificate
  alias X509.Certificate.Extension

  @default_agent_certificate_ttl_seconds 30 * 24 * 60 * 60
  @default_agent_certificate_max_ttl_seconds 90 * 24 * 60 * 60

  def active_signing_ca do
    with_signing_ca(:lookup, nil, fn ca, _ -> {:ok, ca} end)
  end

  def issue_server_certificate(common_name, dns_names) do
    with_signing_ca(:server, nil, fn ca, ca_key ->
      private_key = X509.PrivateKey.new_rsa(2048)

      cert =
        X509.Certificate.new(
          X509.PublicKey.derive(private_key),
          "/O=SecretHub/CN=#{common_name}",
          X509.Certificate.from_pem!(ca.certificate_pem),
          ca_key,
          extensions: [
            subject_alt_name: Extension.subject_alt_name(server_subject_alt_names(dns_names)),
            ext_key_usage: Extension.ext_key_usage([:serverAuth])
          ],
          validity: IssuancePolicy.validity(ca, 365)
        )

      with {:ok, leaf, trust} <- server_chain(cert, ca) do
        {:ok,
         %{
           certificate_pem: leaf,
           private_key_pem: X509.PrivateKey.to_pem(private_key),
           ca_certificate_pem: trust,
           ca_fingerprint: ca.fingerprint
         }}
      end
    end)
  end

  defp server_chain(cert, %Certificate{metadata: %{"external_pki" => true}} = ca) do
    case CA.get_ca_chain_pems(ca) do
      {:ok, [intermediate, root]} ->
        {:ok, X509.Certificate.to_pem(cert) <> intermediate, intermediate <> root}

      _ ->
        {:error, :no_active_ca}
    end
  end

  defp server_chain(cert, ca) do
    {:ok, X509.Certificate.to_pem(cert), ca.certificate_pem}
  end

  def issue_agent_certificate_from_csr(enrollment, csr, previous_certificate \\ nil) do
    with_signing_ca(:agent, previous_certificate, fn ca, ca_key ->
      with {:ok, public_key} <- agent_public_key(ca, csr) do
        cert = build_certificate(enrollment, public_key, ca, ca_key)
        cert_pem = X509.Certificate.to_pem(cert)
        insert_certificate(cert_pem, ca, enrollment, previous_certificate)
      end
    end)
  end

  defp agent_public_key(%Certificate{metadata: %{"external_pki" => true}}, csr),
    do: CSR.supported_agent_public_key(csr)

  defp agent_public_key(_legacy, csr), do: {:ok, X509.CSR.public_key(csr)}

  defp insert_certificate(cert_pem, ca, enrollment, previous_certificate) do
    with {:ok, attrs} <- Certificate.from_pem(cert_pem) do
      %Certificate{}
      |> Certificate.changeset(%{
        serial_number: attrs.serial_number,
        fingerprint: attrs.fingerprint,
        certificate_pem: cert_pem,
        subject: attrs.subject,
        issuer: attrs.issuer,
        common_name: attrs.common_name || enrollment.agent_id,
        organization: attrs.organization || "SecretHub Agents",
        organizational_unit: attrs.organizational_unit,
        valid_from: attrs.valid_from,
        valid_until: attrs.valid_until,
        cert_type: :agent_client,
        key_usage: ["digitalSignature"],
        issuer_id: ca.id,
        enrollment_id: enrollment.id,
        ssh_host_key_fingerprint: enrollment.ssh_host_key_fingerprint,
        entity_id: enrollment.agent_id,
        entity_type: "agent",
        metadata: agent_certificate_metadata(enrollment, previous_certificate)
      })
      |> Repo.insert()
    end
  end

  defp agent_certificate_metadata(enrollment, previous_certificate) do
    metadata = %{
      "san_uri" => get_in(enrollment.required_csr_fields, ["san", "uri"]) || [],
      "san_dns" => get_in(enrollment.required_csr_fields, ["san", "dns"]) || [],
      "extended_key_usage" => ["clientAuth"]
    }

    case previous_certificate do
      nil -> metadata
      %Certificate{id: id} -> Map.put(metadata, "replaces_certificate_id", id)
    end
  end

  defp with_signing_ca(purpose, previous, sign) do
    result =
      IssuancePolicy.with_signer(purpose, nil, fn selected, key ->
        with {:ok, ca} <- selected_ca(selected),
             :ok <- verify_renewal_issuer(ca, previous),
             {:ok, ca_key} <- signing_key(ca, key) do
          sign.(ca, ca_key)
        end
      end)

    case result do
      {:error, :external_issuer_unavailable} -> {:error, :no_active_ca}
      other -> other
    end
  end

  defp selected_ca(nil), do: RootCA.active_ca()
  defp selected_ca(ca), do: {:ok, ca}

  defp signing_key(_ca, key) when not is_nil(key), do: {:ok, key}

  defp signing_key(ca, nil) do
    case decrypt_private_key(ca.private_key_encrypted) do
      {:ok, key} -> {:ok, key}
      _ -> {:error, :ca_private_key_unavailable}
    end
  end

  defp verify_renewal_issuer(_ca, nil), do: :ok

  defp verify_renewal_issuer(%Certificate{id: id}, %Certificate{issuer_id: id}), do: :ok
  defp verify_renewal_issuer(_ca, _previous_certificate), do: {:error, :issuer_changed}

  defp build_certificate(enrollment, public_key, ca, ca_key) do
    san_uri =
      enrollment.required_csr_fields
      |> get_in(["san", "uri"])
      |> List.wrap()
      |> Enum.map(&{:uniformResourceIdentifier, to_charlist(&1)})

    san_dns =
      enrollment.required_csr_fields
      |> get_in(["san", "dns"])
      |> List.wrap()
      |> Enum.map(&{:dNSName, to_charlist(&1)})

    extensions = [
      basic_constraints: Extension.basic_constraints(false),
      key_usage: Extension.key_usage([:digitalSignature]),
      ext_key_usage: Extension.ext_key_usage([:clientAuth]),
      subject_alt_name: Extension.subject_alt_name(san_uri ++ san_dns)
    ]

    X509.Certificate.new(
      public_key,
      "/O=SecretHub Agents/CN=#{enrollment.agent_id}",
      X509.Certificate.from_pem!(ca.certificate_pem),
      ca_key,
      extensions: extensions,
      validity: IssuancePolicy.validity(ca, validity_days())
    )
  end

  defp decrypt_private_key(encrypted_key) do
    case Encryption.decrypt_from_blob(encrypted_key, master_key()) do
      {:ok, key_pem} -> X509.PrivateKey.from_pem(key_pem)
      {:error, reason} -> {:error, reason}
    end
  rescue
    e -> {:error, Exception.message(e)}
  end

  defp master_key do
    case Process.whereis(SealState) do
      nil ->
        if(dev_pki_unsealed_fallback?(), do: dev_fallback_key())

      _pid ->
        case SealState.get_master_key() do
          {:ok, key} -> key
          {:error, _reason} -> nil
        end
    end
  end

  defp dev_pki_unsealed_fallback? do
    Application.get_env(:secrethub_core, :dev_pki_unsealed_fallback, false)
  end

  defp dev_fallback_key do
    :crypto.hash(:sha256, "test-encryption-key-for-pki-testing")
  end

  def validity_days do
    agent_certificate_ttl_seconds()
    |> div(86_400)
  end

  def agent_certificate_ttl_seconds do
    ttl_seconds =
      Application.get_env(
        :secrethub_core,
        :agent_certificate_ttl_seconds,
        @default_agent_certificate_ttl_seconds
      )

    max_ttl_seconds =
      Application.get_env(
        :secrethub_core,
        :agent_certificate_max_ttl_seconds,
        @default_agent_certificate_max_ttl_seconds
      )

    ttl_seconds
    |> min(max_ttl_seconds)
    |> ceil_days()
    |> Kernel.*(86_400)
  end

  defp ceil_days(seconds) when seconds <= 86_400, do: 1
  defp ceil_days(seconds), do: ceil(seconds / 86_400)

  defp server_subject_alt_names(dns_names) do
    dns_names
    |> List.wrap()
    |> Enum.flat_map(fn
      name when is_binary(name) ->
        case :inet.parse_address(to_charlist(name)) do
          {:ok, address} when tuple_size(address) == 4 ->
            [{:iPAddress, address |> Tuple.to_list() |> :erlang.list_to_binary()}]

          {:ok, address} ->
            octets = for segment <- Tuple.to_list(address), into: <<>>, do: <<segment::16>>
            [{:iPAddress, octets}]

          {:error, _reason} ->
            [name]
        end

      _other ->
        []
    end)
    |> Enum.uniq()
  end
end
