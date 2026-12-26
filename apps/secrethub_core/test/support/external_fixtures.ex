defmodule SecretHub.Core.ExternalFixtures do
  @moduledoc false
  import ExUnit.Callbacks
  alias SecretHub.Core.PKI.External
  alias SecretHub.Core.PKI.External.Profile
  alias SecretHub.Core.Vault.SealState
  alias X509.{Certificate, CRL, PrivateKey, PublicKey}
  alias X509.Certificate.Extension

  def boot(%{tmp_dir: dir}) do
    prev = Application.get_env(:secrethub_core, :external_pki)

    on_exit(fn ->
      if prev,
        do: Application.put_env(:secrethub_core, :external_pki, prev),
        else: Application.delete_env(:secrethub_core, :external_pki)
    end)

    Application.put_env(:secrethub_core, :external_pki, %{
      enabled: true,
      environment_id: "lab",
      directory: Path.expand(dir)
    })

    start_supervised!({SealState, operator_node_ref: "isolated", load_timeout: 5_000})
    SecretHub.Core.VaultTestHelpers.await_vault_state(:not_initialized, 6_000)
    {:ok, [share]} = SealState.initialize(1, 1)
    {:ok, %{sealed: false}} = SealState.unseal(share)
    :ok
  end

  def setup_external(ctx) do
    :ok = boot(ctx)
    f = root_fixture()
    {:ok, %{id: id}} = External.register_root(public_bundle(f, 1), f.fingerprint)
    Map.put(f, :root_id, id)
  end

  def root_fixture do
    key = PrivateKey.new_ec(:secp384r1)
    public = PublicKey.derive(key)

    root =
      Certificate.self_signed(key, "/CN=SecretHub lab Root",
        template: :root_ca,
        hash: :sha384,
        extensions: extensions(public, public, 1)
      )

    der = Certificate.to_der(root)
    %{root: root, key: key, fingerprint: Profile.digest(der)}
  end

  defp ski({{:ECPoint, bytes}, _}), do: :crypto.hash(:sha, bytes)

  defp extensions(public, issuer, depth),
    do: [
      basic_constraints: Extension.basic_constraints(true, depth),
      key_usage: Extension.key_usage([:keyCertSign, :cRLSign]),
      ext_key_usage: false,
      subject_key_identifier: false,
      authority_key_identifier: false,
      openssl_ski: Extension.subject_key_identifier(ski(public)),
      openssl_aki: Extension.authority_key_identifier(ski(issuer))
    ]

  def public_bundle(f, n, serials \\ [], options \\ []) do
    now = DateTime.utc_now(:second)
    revoked = for s <- serials, do: CRL.Entry.new(s, now) |> put_elem(3, :asn1_NOVALUE)

    crl =
      CRL.new(
        revoked,
        f.root,
        f.key,
        Keyword.merge(
          [
            hash: :sha384,
            next_update_in_days: 7,
            extensions: [crl_number: CRL.Extension.crl_number(n)]
          ],
          options
        )
      )

    Jason.encode!(%{
      format_version: 1,
      environment_id: "lab",
      root_fingerprint: f.fingerprint,
      root_der_b64: f.root |> Certificate.to_der() |> Base.encode64(),
      crl_der_b64: crl |> CRL.to_der() |> Base.encode64()
    })
  end

  def reply(f, bundle, opts \\ []) do
    m = Jason.decode!(bundle)
    public = m["csr_der_b64"] |> Base.decode64!() |> X509.CSR.from_der!() |> X509.CSR.public_key()
    ext = extensions(public, PublicKey.derive(f.key), 0)

    cert =
      Certificate.new(public, "/CN=" <> m["subject"], f.root, f.key,
        template: :ca,
        hash: :sha384,
        validity: 540,
        extensions: Keyword.merge(ext, opts)
      )

    Map.take(
      m,
      ~w(format_version environment_id request_id root_fingerprint csr_sha256 spki_sha256)
    )
    |> Map.put("certificate_der_b64", cert |> Certificate.to_der() |> Base.encode64())
    |> Map.put("root_der_b64", f.root |> Certificate.to_der() |> Base.encode64())
    |> Jason.encode!()
  end

  def candidate(f) do
    {:ok, %{id: id}} = External.create_request(f.root_id)
    {:ok, %{bundle: raw}} = External.bundle(id)
    {:ok, %{state: "imported"}} = External.import_reply(id, reply(f, raw))
    id
  end

  def activate!(id) do
    {:ok, p} = External.impact(id)
    {:ok, %{certificate_id: ca}} = External.activate(id, p.revision, p.impact_sha256)
    ca
  end
end
