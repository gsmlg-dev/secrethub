defmodule SecretHub.Agent.CertificateRenewal do
  @moduledoc "Schedules and validates renewal of the Agent runtime client certificate."

  alias SecretHub.Agent.{IdentityStore, TLSIdentity}
  alias SecretHub.Shared.Schemas.Certificate

  @capability "agent_certificate_renewal_v1"
  @client_auth {1, 3, 6, 1, 5, 5, 7, 3, 2}
  @trigger_filename "renew-certificate"

  def capability, do: @capability

  def expired?(pem) do
    case Certificate.from_pem(pem) do
      {:ok, %{valid_until: %DateTime{} = at}} -> DateTime.compare(at, DateTime.utc_now()) != :gt
      _ -> false
    end
  end

  @doc false
  def validate_persisted(state_dir, material) do
    case validate_leaf(material) do
      {:error, :certificate_expired} ->
        # Connection probes the original after an interrupted rotation if the
        # replacement has expired. Require a usable original before startup.
        case IdentityStore.previous_for_renewal(state_dir, material.certificate_pem) do
          {:ok, original} -> validate_leaf(original)
          _ -> {:error, :certificate_expired}
        end

      result ->
        result
    end
  end

  defp validate_leaf(material) do
    with [{:Certificate, der, :not_encrypted}] <-
           :public_key.pem_decode(material.certificate_pem),
         {:ok, leaf} <- X509.Certificate.from_der(der),
         {:ok, key} <- X509.PrivateKey.from_pem(material.private_key_pem),
         true <- X509.Certificate.public_key(leaf) == X509.PublicKey.derive(key),
         true <- agent_leaf?(leaf, material.agent_id),
         {:ok, parsed} <- Certificate.from_pem(material.certificate_pem),
         true <- metadata_matches?(material.identity, parsed) do
      cond do
        DateTime.compare(parsed.valid_until, DateTime.utc_now()) != :gt ->
          {:error, :certificate_expired}

        trusted_issuer?(material.ca_chain_pem, der) ->
          :ok

        true ->
          {:error, :invalid_trusted_material}
      end
    else
      _ -> {:error, :invalid_trusted_material}
    end
  rescue
    _ -> {:error, :invalid_trusted_material}
  end

  defp metadata_matches?(identity, certificate) do
    expected = metadata(certificate)
    Map.take(identity, Map.keys(expected)) == Map.take(expected, Map.keys(identity))
  end

  @doc false
  def metadata(cert) do
    %{
      "certificate_fingerprint" => cert.fingerprint,
      "certificate_serial" => cert.serial_number,
      "valid_until" => DateTime.to_iso8601(cert.valid_until)
    }
  end

  def decision(state_dir, %IdentityStore{} = material, now \\ DateTime.utc_now()) do
    case Certificate.from_pem(material.certificate_pem) do
      {:ok, %{valid_from: %DateTime{} = from, valid_until: %DateTime{} = until} = cert} ->
        lifetime = DateTime.diff(until, from)
        due = renewal_time(from, until)

        cond do
          lifetime <= 0 -> {:error, :invalid_certificate_validity}
          DateTime.compare(now, until) != :lt -> {:error, :certificate_expired}
          DateTime.compare(now, from) == :lt -> {:wait, DateTime.diff(from, now, :millisecond)}
          DateTime.compare(now, due) != :lt -> :renew
          trigger_matches?(state_dir, cert.fingerprint) -> :renew
          true -> {:wait, DateTime.diff(due, now, :millisecond)}
        end

      _ ->
        {:error, :invalid_certificate_validity}
    end
  end

  def renew(state_dir, %IdentityStore{} = material, issue) when is_function(issue, 1) do
    generate = fn ->
      TLSIdentity.generate(%{
        "subject" => %{"O" => "SecretHub Agents", "CN" => material.agent_id}
      })
    end

    with {:ok, request} <- IdentityStore.begin_renewal(state_dir, material, generate),
         {:ok, response} <- issue.(request.csr_pem),
         {:ok, replacement, metadata} <- validate(material, request, response) do
      IdentityStore.save_renewal(state_dir, material, request.csr_pem, replacement, metadata)
    end
  end

  def clear_trigger(state_dir, fingerprint) do
    if trigger_matches?(state_dir, fingerprint) do
      File.rm(Path.join(state_dir, @trigger_filename))
    end

    :ok
  end

  defp trigger_matches?(state_dir, fingerprint) do
    path = Path.join(state_dir, @trigger_filename)
    expected = String.replace(fingerprint, ":", "")

    with {:ok, %{type: :regular, size: size, mode: mode}}
         when size in 64..65 and Bitwise.band(mode, 0o022) == 0 <- File.lstat(path),
         {:ok, file} <- File.open(path, [:raw, :binary, :read]) do
      try do
        case :file.read(file, 66) do
          {:ok, ^expected} -> true
          {:ok, <<^expected::binary-size(64), "\n">>} -> true
          _ -> false
        end
      after
        File.close(file)
      end
    else
      _ -> false
    end
  end

  defp validate(material, request, %{"certificate_pem" => pem}) when is_binary(pem) do
    with [{:Certificate, der, :not_encrypted}] <- :public_key.pem_decode(pem),
         {:ok, current} <- X509.Certificate.from_pem(material.certificate_pem),
         {:ok, replacement} <- X509.Certificate.from_der(der),
         {:ok, private_key} <- X509.PrivateKey.from_pem(request.private_key_pem),
         true <- X509.Certificate.public_key(replacement) == X509.PublicKey.derive(private_key),
         true <- matching_identity?(current, replacement, material.agent_id),
         true <- trusted_issuer?(material.ca_chain_pem, der),
         {:ok, before} <- Certificate.from_pem(material.certificate_pem),
         {:ok, updated} <- Certificate.from_pem(pem),
         true <- fresh_lifetime?(updated, before) do
      {:ok, pem, metadata(updated)}
    else
      _ -> {:error, :invalid_renewed_certificate}
    end
  rescue
    _ -> {:error, :invalid_renewed_certificate}
  end

  defp validate(_material, _request, _response), do: {:error, :invalid_renewed_certificate}

  defp fresh_lifetime?(%{valid_from: from, valid_until: until}, %{valid_from: previous_from}) do
    now = DateTime.utc_now()

    DateTime.compare(from, previous_from) != :lt and
      DateTime.compare(now, from) != :lt and DateTime.compare(now, until) == :lt
  end

  defp renewal_time(from, until),
    do: DateTime.add(from, div(DateTime.diff(until, from) * 7 + 9, 10), :second)

  defp matching_identity?(current, replacement, agent_id) do
    agent_leaf?(replacement, agent_id) and
      same_extension?(current, replacement, :subject_alt_name) and
      same_extension?(current, replacement, :basic_constraints) and
      same_extension?(current, replacement, :key_usage)
  end

  defp agent_leaf?(replacement, agent_id) do
    X509.Certificate.subject(replacement, "CN") == [agent_id] and
      X509.Certificate.subject(replacement, "O") == ["SecretHub Agents"] and
      agent_san?(replacement, agent_id) and
      match?(
        {:Extension, _, _, [@client_auth]},
        X509.Certificate.extension(replacement, :ext_key_usage)
      )
  end

  defp agent_san?(leaf, agent_id) do
    case X509.Certificate.extension(leaf, :subject_alt_name) do
      {:Extension, _, _, names} ->
        {:uniformResourceIdentifier, to_charlist("urn:secrethub:agent:#{agent_id}")} in names

      _ ->
        false
    end
  end

  defp same_extension?(current, replacement, type),
    do: X509.Certificate.extension(current, type) == X509.Certificate.extension(replacement, type)

  # The same CA bundle pins trust for runtime TLS. Each certificate in it is a
  # trust anchor, so the leaf must validate under a certificate already trusted.
  defp trusted_issuer?(ca_pem, cert_der) do
    Enum.any?(:public_key.pem_decode(ca_pem), fn
      {:Certificate, ca_der, :not_encrypted} ->
        match?({:ok, _}, :public_key.pkix_path_validation(ca_der, [cert_der], []))

      _ ->
        false
    end)
  end
end
