defmodule SecretHub.Core.PKI.External.Package do
  @moduledoc "Strict public transfer files. Only the request is rendered on Core."
  alias SecretHub.Core.PKI.External.{Profile, Request}
  alias SecretHub.Shared.Crypto.Encryption
  alias X509.{CSR, PrivateKey, PublicKey}

  @public ~w(format_version environment_id root_fingerprint root_der_b64 crl_der_b64)
  @reply ~w(format_version environment_id request_id root_fingerprint csr_sha256 spki_sha256 certificate_der_b64 root_der_b64)

  def public(bytes, env, expected) do
    m = read(bytes, @public)
    ^env = m["environment_id"]
    ^expected = m["root_fingerprint"]
    der = decode(m["root_der_b64"])
    issuer = Profile.root(der, expected, env)
    crl = decode(m["crl_der_b64"])
    listing = Profile.crl(crl, issuer)

    {%{
       environment_id: env,
       fingerprint: expected,
       spki_sha256: Profile.spki(issuer.key),
       der: der,
       crl: crl,
       crl_number: listing.number,
       next_update: listing.until,
       valid_until: issuer.until
     }, listing}
  end

  defp read(bytes, fields) do
    true = byte_size(bytes) in 1..140_000
    %Jason.OrderedObject{values: pairs} = Jason.decode!(bytes, objects: :ordered_objects)
    true = Enum.sort(Enum.map(pairs, &elem(&1, 0))) == Enum.sort(fields)
    %{"format_version" => 1} = Map.new(pairs)
  end

  defp decode(value) do
    bytes = Base.decode64!(value)
    ^value = Base.encode64(bytes)
    bytes
  end

  def new(root, master) do
    now = DateTime.utc_now(:second)
    limit = Enum.min([DateTime.add(now, 730, :day), root.valid_until], DateTime)
    true = DateTime.diff(limit, now) > 86_400
    key = PrivateKey.new_ec(:secp384r1)
    {:ok, sealed} = Encryption.encrypt_to_blob(PrivateKey.to_pem(key), master)
    name = Profile.name(root.environment_id, :intermediate)
    csr = CSR.new(key, "/CN=" <> name, hash: :sha384)
    true = CSR.valid?(csr)
    der = CSR.to_der(csr)

    request = %Request{
      id: Ecto.UUID.generate(),
      root_id: root.id,
      state: "exported",
      key_ciphertext: sealed,
      spki_sha256: Profile.spki(PublicKey.derive(key)),
      expires_at: DateTime.add(now, 86_400),
      validity_limit: limit
    }

    bytes = freeze(request, root, der)
    %{request | bundle: bytes, digest: Profile.digest(bytes)}
  end

  defp freeze(req, root, der) do
    Jason.encode!(%Jason.OrderedObject{
      values: [
        {"format_version", 1},
        {"environment_id", root.environment_id},
        {"request_id", req.id},
        {"root_fingerprint", root.fingerprint},
        {"profile", "intermediate-p384-v1"},
        {"csr_der_b64", Base.encode64(der)},
        {"csr_sha256", Profile.digest(der)},
        {"spki_sha256", req.spki_sha256},
        {"subject", Profile.name(root.environment_id, :intermediate)},
        {"validity_limit", DateTime.to_unix(req.validity_limit)},
        {"expires_at", DateTime.to_unix(req.expires_at)}
      ]
    })
  end

  def validate!(req, root, master) do
    true = Profile.digest(req.bundle) == req.digest
    der = Jason.decode!(req.bundle)["csr_der_b64"] |> decode()
    true = freeze(req, root, der) == req.bundle
    csr = CSR.from_der!(der)
    true = CSR.valid?(csr)
    ^der = CSR.to_der(csr)
    key = CSR.public_key(csr)
    true = Profile.spki(key) == req.spki_sha256
    {:ok, pem} = Encryption.decrypt_from_blob(req.key_ciphertext, master)
    ^key = PrivateKey.from_pem!(pem) |> PublicKey.derive()
    Profile.digest(der)
  end

  def import_reply(req, root, master, bytes) do
    true = byte_size(bytes) <= 16_384
    m = read(bytes, @reply)
    true = m["environment_id"] == root.environment_id
    true = m["request_id"] == req.id
    true = m["root_fingerprint"] == root.fingerprint
    true = decode(m["root_der_b64"]) == root.der
    true = m["spki_sha256"] == req.spki_sha256
    true = m["csr_sha256"] == validate!(req, root, master)
    der = decode(m["certificate_der_b64"])
    cert = verify!(%{req | der: der}, root)

    %{
      der: der,
      serial: Integer.to_string(cert.serial),
      response_digest: Profile.digest(bytes),
      state: "imported"
    }
  end

  def root!(root) do
    ca = Profile.root(root.der, root.fingerprint, root.environment_id)
    listing = Profile.crl(root.crl, ca)
    true = root.crl_number == listing.number and root.next_update == listing.until
    {ca, listing}
  end

  def verify!(request, root) do
    {ca, listing} = root!(root)

    cert =
      Profile.intermediate(
        request.der,
        ca,
        root.environment_id,
        request.spki_sha256,
        request.validity_limit
      )

    false = MapSet.member?(listing.revoked, cert.serial)
    cert
  end
end
