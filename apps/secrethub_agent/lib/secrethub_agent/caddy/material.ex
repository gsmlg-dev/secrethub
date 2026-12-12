defmodule SecretHub.Agent.Caddy.Material do
  @moduledoc false

  alias SecretHub.Shared.HostCredentials

  def validate(pem, server_name) when is_binary(server_name), do: validate(pem, [server_name])

  def validate(pem, [_ | _] = server_names) when is_binary(pem) do
    entries = :public_key.pem_decode(pem)
    certificates = Enum.filter(entries, &match?({:Certificate, _, :not_encrypted}, &1))
    keys = Enum.reject(entries, &match?({:Certificate, _, :not_encrypted}, &1))

    with true <- byte_size(pem) <= HostCredentials.max_value_bytes(),
         [{_, _, :not_encrypted} = key_entry] <- keys,
         true <- elem(key_entry, 0) in [:RSAPrivateKey, :ECPrivateKey, :PrivateKeyInfo],
         [{:Certificate, der, :not_encrypted} | _] <- certificates,
         key <- :public_key.pem_entry_decode(key_entry),
         leaf <- X509.Certificate.from_der!(der),
         true <- X509.Certificate.public_key(leaf) == X509.PublicKey.derive(key),
         true <- Enum.all?(certificates, &valid_now?/1),
         true <- server_auth?(leaf),
         true <- Enum.all?(server_names, &matches_hostname?(leaf, &1)) do
      {:ok,
       %{
         fullchain: :public_key.pem_encode(certificates),
         key: X509.PrivateKey.to_pem(key),
         fingerprint: fingerprint(der)
       }}
    else
      _ -> {:error, :invalid_certificate_material}
    end
  rescue
    _ -> {:error, :invalid_certificate_material}
  end

  def validate(_, _), do: {:error, :invalid_certificate_material}

  def fingerprint(der), do: Base.encode16(:crypto.hash(:sha256, der), case: :lower)

  defp matches_hostname?(leaf, server_name) do
    :public_key.pkix_verify_hostname(leaf, [{:dns_id, to_charlist(server_name)}],
      match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
    )
  end

  defp valid_now?({:Certificate, der, :not_encrypted}) do
    {:Validity, first, last} = X509.Certificate.validity(X509.Certificate.from_der!(der))
    now = DateTime.utc_now()

    DateTime.compare(X509.DateTime.to_datetime(first), now) != :gt and
      DateTime.compare(X509.DateTime.to_datetime(last), now) == :gt
  end

  defp server_auth?(certificate) do
    case X509.Certificate.extension(certificate, :ext_key_usage) do
      nil -> true
      {:Extension, _, _, usages} -> {1, 3, 6, 1, 5, 5, 7, 3, 1} in usages
    end
  end
end
