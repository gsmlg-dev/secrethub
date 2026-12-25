defmodule SecretHub.Core.Operator.Proof do
  @moduledoc "Strict P-256 public key, CSR, direct client leaf and compact JWS verification."

  alias SecretHub.Shared.Kubernetes.StrictJSON
  alias X509.Certificate

  def sha(bytes), do: :crypto.hash(:sha256, bytes)
  def hex(bytes), do: bytes |> sha() |> Base.encode16(case: :lower)
  def url(bytes), do: Base.url_encode64(bytes, padding: false)
  def segment(map), do: map |> Jason.encode!() |> url()

  def unurl(encoded) when is_binary(encoded) do
    with {:ok, raw} <- Base.url_decode64(encoded, padding: false),
         ^encoded <- url(raw) do
      {:ok, raw}
    else
      _ -> :error
    end
  end

  def unurl(_), do: :error

  defp der(input) when is_binary(input) and byte_size(input) <= 16_384 do
    with {:ok, bytes} <- Base.decode64(input), ^input <- Base.encode64(bytes), do: {:ok, bytes}
  end

  defp der(_), do: :error

  defp p256({{:ECPoint, <<4, _::binary-size(64)>>}, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}}),
    do: true

  defp p256(_), do: false

  def verify(compact, spki, header) when is_binary(compact) and byte_size(compact) <= 16_384 do
    with [h, p, s] <- String.split(compact, "."),
         {:ok, encoded} <- unurl(h),
         {:ok, ^header} <- StrictJSON.decode(encoded, 1024),
         {:ok, body} <- unurl(p),
         {:ok, claims} when is_map(claims) <- StrictJSON.decode(body, 8192),
         {:ok, <<_::binary-size(64)>>} <- unurl(s),
         {:ok, key} <- X509.PublicKey.from_der(spki),
         true <- p256(key),
         {true, ^body, _} <- JOSE.JWS.verify_strict(JOSE.JWK.from_key(key), ["ES256"], compact) do
      {:ok, claims, sha(h <> "." <> p)}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  end

  def verify(_, _, _), do: :error

  def pairing(pair, input) do
    with {:ok,
          %{
            "pair_id" => id,
            "environment_id" => env,
            "nonce" => nonce,
            "device_label" => label,
            "ka_spki_der" => public_key,
            "kt_csr_der" => request,
            "proof" => signature
          } = fields} <- StrictJSON.decode(input, 65_536),
         true <-
           map_size(fields) == 7 and id == pair.id and env == pair.environment_id and
             nonce == pair.nonce,
         true <-
           is_binary(label) and Regex.match?(~r/\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}\z/, label),
         {:ok, ka} <- der(public_key),
         {:ok, key} <- X509.PublicKey.from_der(ka),
         true <- p256(key) and X509.PublicKey.to_der(key) == ka,
         {:ok, csr_der} <- der(request),
         {:ok, csr} <- X509.CSR.from_der(csr_der),
         kt = X509.CSR.public_key(csr),
         true <-
           p256(kt) and kt != key and X509.CSR.to_der(csr) == csr_der and X509.CSR.valid?(csr),
         kt_hash = hex(X509.PublicKey.to_der(kt)),
         ka_hash = hex(ka),
         expected = %{
           "v" => 1,
           "pair_id" => id,
           "environment_id" => env,
           "nonce" => nonce,
           "device_label" => label,
           "invitation_sha256" => pair.invitation_sha256,
           "kt_sha256" => kt_hash,
           "ka_sha256" => ka_hash
         },
         {:ok, ^expected, _} <-
           verify(signature, ka, %{"alg" => "ES256", "typ" => "sh-pair-v1+jws"}) do
      {:ok,
       %{
         kt_sha256: kt_hash,
         key_id: ka_hash,
         label: label,
         ka_spki: ka,
         csr: X509.CSR.to_pem(csr)
       }}
    else
      _ -> {:error, :invalid_proof}
    end
  rescue
    _ -> {:error, :invalid_proof}
  end

  def ca!(pem) do
    {:ok, cert} = Certificate.from_pem(pem)

    {:Extension, _, _, {:BasicConstraints, true, _}} =
      Certificate.extension(cert, :basic_constraints)

    {:Extension, _, _, ku} = Certificate.extension(cert, :key_usage)
    true = :keyCertSign in ku
    cert
  end

  # The mobile profile has a single dedicated, directly signing client CA.
  def leaf(encoded, issuer, kt_sha256) do
    with {:ok, bytes} <- der(encoded),
         {:ok, cert} <- Certificate.from_der(bytes),
         true <- Certificate.to_der(cert) == bytes,
         true <- Certificate.issuer(cert) == Certificate.subject(issuer),
         {:ok, _} <- :public_key.pkix_path_validation(issuer, [cert], []),
         {:Extension, _, _, {:BasicConstraints, false, _}} <-
           Certificate.extension(cert, :basic_constraints),
         {:Extension, _, _, usage} <- Certificate.extension(cert, :key_usage),
         true <- :digitalSignature in usage and :keyCertSign not in usage,
         {:Extension, _, _, [{1, 3, 6, 1, 5, 5, 7, 3, 2}]} <-
           Certificate.extension(cert, :ext_key_usage),
         ^kt_sha256 <- hex(X509.PublicKey.to_der(Certificate.public_key(cert))),
         {:ok, first, last} <- validity(cert, issuer) do
      {:ok, %{leaf_sha256: hex(bytes), not_before: first, not_after: last}}
    else
      _ -> {:error, :certificate_invalid}
    end
  rescue
    _ -> {:error, :certificate_invalid}
  end

  defp validity(cert, issuer) do
    {:Validity, start, finish} = Certificate.validity(cert)
    {:Validity, from, until} = Certificate.validity(issuer)
    first = Enum.max(Enum.map([start, from], &X509.DateTime.to_datetime/1), DateTime)
    last = Enum.min(Enum.map([finish, until], &X509.DateTime.to_datetime/1), DateTime)
    now = DateTime.utc_now()

    if DateTime.compare(first, now) != :gt and DateTime.compare(last, now) == :gt do
      {:ok, DateTime.truncate(first, :second), DateTime.truncate(last, :second)}
    else
      :error
    end
  end
end
