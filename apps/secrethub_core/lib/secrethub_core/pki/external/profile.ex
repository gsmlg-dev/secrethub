defmodule SecretHub.Core.PKI.External.Profile do
  @moduledoc """
  Version 1 is a closed P-384 / SHA-384 profile. All signed data is decoded
  with OTP. DER, issuer, key identifier, purpose and time are checked even
  when the operator supplied a matching out-of-band fingerprint.
  """
  alias X509.{Certificate, CRL, PublicKey}

  @sha384 {1, 2, 840, 10_045, 4, 3, 3}
  @curve {1, 3, 132, 0, 34}

  def digest(bytes), do: :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  def spki(key), do: key |> PublicKey.to_der() |> digest()
  def name(env, :root), do: "SecretHub #{env} Root"
  def name(env, :intermediate), do: "SecretHub #{env} Intermediate"

  def root(der, fingerprint, env) do
    ^fingerprint = digest(der)
    root = decode(der, name(env, :root), 1)
    verify_issuer(root, root)
    root
  end

  def intermediate(der, root, env, expected_spki, limit) do
    issuer = decode(der, name(env, :intermediate), 0)
    ^expected_spki = spki(issuer.key)
    true = issuer.key != root.key
    true = issuer.serial != root.serial
    true = DateTime.compare(issuer.until, limit) != :gt
    true = DateTime.compare(issuer.until, root.until) != :gt
    true = DateTime.compare(issuer.since, root.since) != :lt
    verify_issuer(issuer, root)
    {:ok, _} = :public_key.pkix_path_validation(root.cert, [der], [])
    issuer
  end

  defp decode(der, expected_cn, path_length) do
    true = byte_size(der) in 256..4096
    cert = Certificate.from_der!(der)
    ^der = Certificate.to_der(cert)
    :v3 = Certificate.version(cert)
    {_, @sha384, :asn1_NOVALUE} = elem(cert, 2)
    {_, @sha384, :asn1_NOVALUE} = elem(elem(cert, 1), 3)

    {{:ECPoint, <<4, _::binary-size(96)>> = point}, {:namedCurve, @curve}} =
      key = Certificate.public_key(cert)

    {:rdnSequence, [[{:AttributeTypeAndValue, {2, 5, 4, 3}, _}]]} = Certificate.subject(cert)
    [^expected_cn] = Certificate.subject(cert, :commonName)
    serial = Certificate.serial(cert)
    true = serial > 0 and bit_size(:binary.encode_unsigned(serial)) <= 160
    {:Validity, a, b} = Certificate.validity(cert)
    since = X509.DateTime.to_datetime(a)
    until = X509.DateTime.to_datetime(b)
    current!(since, until)
    # RFC 5280 method 1, used only as the certificate's public key identifier.
    ski = :crypto.hash(:sha, point)
    extensions = Certificate.extensions(cert)
    4 = length(extensions)

    {:Extension, _, true, {:BasicConstraints, true, ^path_length}} =
      Certificate.extension(cert, :basic_constraints)

    {:Extension, _, true, [:keyCertSign, :cRLSign]} = Certificate.extension(cert, :key_usage)
    {:Extension, _, false, ^ski} = Certificate.extension(cert, :subject_key_identifier)
    %{cert: cert, key: key, ski: ski, serial: serial, der: der, since: since, until: until}
  end

  defp verify_issuer(child, issuer) do
    true = Certificate.issuer(child.cert) == Certificate.subject(issuer.cert)
    ski = issuer.ski

    {:Extension, _, false, {:AuthorityKeyIdentifier, ^ski, :asn1_NOVALUE, :asn1_NOVALUE}} =
      Certificate.extension(child.cert, :authority_key_identifier)

    true = :public_key.pkix_verify(child.der, issuer.key)
  end

  def crl(bytes, root, check_time \\ true) do
    true = byte_size(bytes) in 64..98_304
    crl = CRL.from_der!(bytes)
    ^bytes = CRL.to_der(crl)
    :v2 = elem(elem(crl, 1), 1)
    {_, @sha384, :asn1_NOVALUE} = elem(crl, 2)
    {_, @sha384, :asn1_NOVALUE} = elem(elem(crl, 1), 2)
    true = CRL.valid?(crl, root.cert)
    true = CRL.issuer(crl) == Certificate.subject(root.cert)
    2 = length(CRL.extensions(crl))
    {:Extension, _, false, id} = CRL.extension(crl, :authority_key_identifier)
    ski = root.ski

    {:AuthorityKeyIdentifier, ^ski, :asn1_NOVALUE, :asn1_NOVALUE} =
      :public_key.der_decode(:AuthorityKeyIdentifier, id)

    {:Extension, _, false, n} = CRL.extension(crl, :crl_number)
    number = :public_key.der_decode(:CRLNumber, n)
    true = number in 1..9_223_372_036_854_775_807
    since = CRL.this_update(crl)
    until = CRL.next_update(crl)
    if check_time, do: current!(since, until)
    true = DateTime.diff(until, since) in 1..2_592_000
    true = DateTime.compare(until, root.until) != :gt
    true = DateTime.compare(since, root.since) != :lt
    entries = CRL.list(crl)
    true = length(entries) <= 2048

    revoked =
      MapSet.new(entries, fn {_, serial, date, :asn1_NOVALUE} ->
        true = serial > 0
        true = DateTime.compare(X509.DateTime.to_datetime(date), since) != :gt
        serial
      end)

    true = MapSet.size(revoked) == length(entries)
    %{number: number, until: until, since: since, revoked: revoked}
  end

  defp current!(since, until) do
    now = DateTime.utc_now(:second)
    true = DateTime.compare(now, since) != :lt
    :lt = DateTime.compare(now, until)
  end
end
