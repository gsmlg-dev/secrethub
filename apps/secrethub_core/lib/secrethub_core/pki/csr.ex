defmodule SecretHub.Core.PKI.CSR do
  @moduledoc """
  CSR parsing and validation helpers for Agent and application certificates.
  """

  @supported_algorithms ~w(rsa ecdsa)
  @supported_ec_curves [
    {1, 2, 840, 10_045, 3, 1, 7},
    {1, 3, 132, 0, 34}
  ]

  @agent_curves @supported_ec_curves ++ [{1, 3, 132, 0, 35}]
  @max_agent_rsa_modulus Integer.pow(2, 4_096) - 1

  def parse(csr_pem) when is_binary(csr_pem) do
    with {:ok, csr} <- X509.CSR.from_pem(csr_pem),
         true <- X509.CSR.valid?(csr) do
      {:ok, csr}
    else
      false -> {:error, "CSR signature is invalid"}
      {:error, :not_found} -> {:error, "CSR PEM block not found"}
      {:error, :malformed} -> {:error, "CSR is malformed"}
      {:error, reason} -> {:error, "CSR parse failed: #{inspect(reason)}"}
    end
  rescue
    e -> {:error, "CSR parse failed: #{Exception.message(e)}"}
  end

  def parse(_), do: {:error, "CSR must be PEM text"}

  @doc "Use the same Agent key profile for renewal and externally signed enrollment."
  def supported_agent_public_key(csr) do
    case X509.CSR.public_key(csr) do
      {:RSAPublicKey, modulus, _} = key when modulus <= @max_agent_rsa_modulus ->
        validate_public_key(key)

      {{:ECPoint, point}, {:namedCurve, curve}} = key
      when is_binary(point) and curve in @agent_curves ->
        {:ok, key}

      _ ->
        {:error, :unsupported_key}
    end
  rescue
    _ -> {:error, :invalid_csr}
  end

  @doc "Return the verified CSR's key if it meets the App and generic client profile."
  def supported_public_key(csr) do
    csr
    |> X509.CSR.public_key()
    |> validate_public_key()
  rescue
    _error -> {:error, :invalid_csr}
  end

  defp validate_public_key({:RSAPublicKey, modulus, exponent} = public_key)
       when is_integer(modulus) and modulus > 0 and is_integer(exponent) do
    if rsa_modulus_bits(modulus) >= 2048 and exponent >= 3 and exponent < modulus and
         rem(exponent, 2) == 1,
       do: {:ok, public_key},
       else: {:error, :unsupported_key}
  end

  defp validate_public_key({{:ECPoint, point}, {:namedCurve, curve}} = public_key)
       when is_binary(point) do
    if curve in @supported_ec_curves,
      do: {:ok, public_key},
      else: {:error, :unsupported_key}
  end

  defp validate_public_key({point, {:namedCurve, curve}} = public_key)
       when is_binary(point) do
    if curve in @supported_ec_curves,
      do: {:ok, public_key},
      else: {:error, :unsupported_key}
  end

  defp validate_public_key(_public_key), do: {:error, :unsupported_key}

  defp rsa_modulus_bits(modulus) do
    modulus
    |> :binary.encode_unsigned()
    |> then(fn <<first, _rest::binary>> = bytes ->
      byte_size(bytes) * 8 - leading_zero_bits(first)
    end)
  end

  defp leading_zero_bits(byte) when byte >= 128, do: 0
  defp leading_zero_bits(byte) when byte >= 64, do: 1
  defp leading_zero_bits(byte) when byte >= 32, do: 2
  defp leading_zero_bits(byte) when byte >= 16, do: 3
  defp leading_zero_bits(byte) when byte >= 8, do: 4
  defp leading_zero_bits(byte) when byte >= 4, do: 5
  defp leading_zero_bits(byte) when byte >= 2, do: 6
  defp leading_zero_bits(1), do: 7

  def supported_host_key_algorithm?(algorithm), do: algorithm in @supported_algorithms

  def public_key_fingerprint(csr) do
    csr
    |> X509.CSR.public_key()
    |> ssh_fingerprint()
  end

  def ssh_fingerprint(public_key) do
    public_key
    |> ssh_public_key_blob()
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode64(padding: false)
    |> then(&"SHA256:#{&1}")
  end

  defp ssh_public_key_blob({:RSAPublicKey, modulus, exponent}) do
    string("ssh-rsa") <> mpint(exponent) <> mpint(modulus)
  end

  defp ssh_public_key_blob({{:ECPoint, point}, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}}) do
    curve = "nistp256"
    string("ecdsa-sha2-#{curve}") <> string(curve) <> string(point)
  end

  defp ssh_public_key_blob({point, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}})
       when is_binary(point) do
    curve = "nistp256"
    string("ecdsa-sha2-#{curve}") <> string(curve) <> string(point)
  end

  defp ssh_public_key_blob(public_key) do
    :public_key.der_encode(:SubjectPublicKeyInfo, X509.PublicKey.wrap(public_key))
  end

  defp string(value) when is_binary(value), do: <<byte_size(value)::32, value::binary>>

  defp mpint(integer) when is_integer(integer) do
    bytes = :binary.encode_unsigned(integer)
    bytes = if match?(<<1::1, _::bitstring>>, bytes), do: <<0, bytes::binary>>, else: bytes
    <<byte_size(bytes)::32, bytes::binary>>
  end
end
