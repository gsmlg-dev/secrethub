defmodule SecretHub.Agent.CertificateRenewalTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.{CertificateRenewal, Connection, IdentityStore, TLSIdentity}
  alias X509.Certificate.{Extension, Validity}

  @moduletag :tmp_dir
  @agent_id "agent-test"
  @subject "/O=SecretHub Agents/CN=agent-test"
  @sans [
    {:uniformResourceIdentifier, ~c"urn:secrethub:agent:agent-test"},
    {:uniformResourceIdentifier, ~c"urn:secrethub:hostkey-sha256:real-host"}
  ]

  setup %{tmp_dir: dir} do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    ca_key = X509.PrivateKey.new_ec(:secp256r1)
    ca = X509.Certificate.self_signed(ca_key, "/CN=Renewal test", template: :root_ca)
    old_key = X509.PrivateKey.new_ec(:secp256r1)
    old_cert = issue(X509.PublicKey.derive(old_key), ca, ca_key, now, -7_000, 3_000)

    assert :ok =
             IdentityStore.write(dir, %{
               agent_id: @agent_id,
               certificate_pem: X509.Certificate.to_pem(old_cert),
               private_key_pem: X509.PrivateKey.to_pem(old_key),
               ca_chain_pem: X509.Certificate.to_pem(ca),
               connect_info: %{
                 "trusted_websocket_endpoint" => "wss://core.example/agent/socket/websocket"
               },
               identity: %{"agent_id" => @agent_id, "minimum_uds_auth_version" => 1}
             })

    %{now: now, ca: ca, ca_key: ca_key, old_cert: old_cert}
  end

  test "only renews at 70 percent, or earlier with a matching local trigger", context do
    %{tmp_dir: dir, now: now, old_cert: old_cert} = context
    earlier = DateTime.add(now, -1, :second)
    {:ok, material} = IdentityStore.load(dir)
    assert CertificateRenewal.decision(dir, material, earlier) == {:wait, 1_000}
    assert CertificateRenewal.decision(dir, material, now) == :renew

    trigger = Path.join(dir, "renew-certificate")
    digest = Base.encode16(:crypto.hash(:sha256, X509.Certificate.to_der(old_cert)), case: :lower)
    File.write!(trigger, String.duplicate("x", 1_048_576))
    assert CertificateRenewal.decision(dir, material, earlier) == {:wait, 1_000}
    File.write!(trigger, digest <> "  \n")
    assert CertificateRenewal.decision(dir, material, earlier) == {:wait, 1_000}
    File.write!(trigger, digest <> "\n")
    assert CertificateRenewal.decision(dir, material, earlier) == :renew

    assert {:error, :certificate_expired} =
             CertificateRenewal.decision(dir, material, DateTime.add(now, 3_000, :second))
  end

  test "retains the old material on an invalid issuance reply and reuses the exact CSR",
       context do
    %{tmp_dir: dir, now: now, ca: ca, ca_key: ca_key} = context
    owner = self()
    {:ok, old} = IdentityStore.load(dir)

    assert {:error, :invalid_renewed_certificate} =
             CertificateRenewal.renew(dir, old, fn csr ->
               send(owner, {:csr, csr})
               wrong_key = X509.PrivateKey.new_ec(:secp256r1)
               cert = issue(X509.PublicKey.derive(wrong_key), ca, ca_key, now, -300, 10_000)
               {:ok, %{"certificate_pem" => X509.Certificate.to_pem(cert)}}
             end)

    assert_received {:csr, original_csr}
    assert {:error, :eio} = IdentityStore.load(dir, fn ^dir -> {:error, :eio} end)
    assert {:ok, ^old} = IdentityStore.load(dir)

    assert {:ok, renewed} =
             CertificateRenewal.renew(dir, old, fn csr ->
               assert csr == original_csr
               {:ok, csr} = X509.CSR.from_pem(csr)
               assert X509.CSR.valid?(csr)
               # Renewal also works after the operator shortens the TTL.
               cert = issue(X509.CSR.public_key(csr), ca, ca_key, now, -300, 2_000)
               {:ok, %{"certificate_pem" => X509.Certificate.to_pem(cert)}}
             end)

    assert renewed.agent_id == old.agent_id
    refute renewed.certificate_pem == old.certificate_pem
    refute renewed.private_key_pem == old.private_key_pem
    # The journal can be visible after a rename whose directory sync failed.
    assert {:error, :eio} = IdentityStore.load(dir, fn ^dir -> {:error, :eio} end)
    assert File.read!(Path.join(dir, "agent-cert.pem")) == old.certificate_pem
    assert {:ok, ^renewed} = IdentityStore.load(dir)
    assert IdentityStore.renewal_candidate?(dir, renewed.certificate_pem)
    assert {:ok, 2} = IdentityStore.persist_minimum_uds_auth_version(dir, 2)

    # The legacy layout still has both old files before runtime acceptance.
    assert File.read!(Path.join(dir, "agent-cert.pem")) == old.certificate_pem
    assert File.read!(Path.join(dir, "agent-key.pem")) == old.private_key_pem
    trigger = Path.join(dir, "renew-certificate")

    fingerprint =
      Base.encode16(:crypto.hash(:sha256, X509.Certificate.to_der(context.old_cert)),
        case: :lower
      )

    File.write!(trigger, fingerprint <> "\n")

    assert :ok = IdentityStore.confirm_renewal(dir, old.certificate_pem)
    assert IdentityStore.renewal_candidate?(dir, renewed.certificate_pem)
    assert File.exists?(trigger)

    # Recover from an interrupted compaction that replaced only one file.
    File.write!(Path.join(dir, "agent-cert.pem"), renewed.certificate_pem)
    assert {:ok, %{private_key_pem: key}} = IdentityStore.load(dir)
    assert key == renewed.private_key_pem

    assert :ok = IdentityStore.confirm_renewal(dir, renewed.certificate_pem)
    refute IdentityStore.renewal_candidate?(dir, renewed.certificate_pem)
    assert File.read!(Path.join(dir, "agent-cert.pem")) == renewed.certificate_pem
    assert File.read!(Path.join(dir, "agent-key.pem")) == renewed.private_key_pem
    assert {:ok, %{identity: %{"minimum_uds_auth_version" => 2}}} = IdentityStore.load(dir)
    refute File.exists?(trigger)
  end

  test "a still-authorized old leaf can resume issuance without discarding the original CSR",
       context do
    %{tmp_dir: dir, now: now, ca: ca, ca_key: ca_key} = context
    {:ok, old} = IdentityStore.load(dir)
    owner = self()

    issue = fn pem ->
      send(owner, {:renewed_csr, pem})
      {:ok, csr} = X509.CSR.from_pem(pem)
      cert = issue(X509.CSR.public_key(csr), ca, ca_key, now, -300, 10_000)
      {:ok, %{"certificate_pem" => X509.Certificate.to_pem(cert)}}
    end

    assert {:ok, replacement} = CertificateRenewal.renew(dir, old, issue)
    assert_received {:renewed_csr, pem}
    assert {:ok, ^old} = IdentityStore.previous_for_renewal(dir, replacement.certificate_pem)
    assert {:ok, ^replacement} = IdentityStore.load(dir)

    assert :ok =
             IdentityStore.defer_renewal(dir, old.certificate_pem, replacement.certificate_pem)

    assert {:ok, ^old} = IdentityStore.load(dir)

    assert {:error, :replacement_recently_rejected} =
             CertificateRenewal.renew(dir, old, fn ^pem ->
               {:ok, %{"certificate_pem" => replacement.certificate_pem}}
             end)

    assert {:ok, retry} = CertificateRenewal.renew(dir, old, issue)
    assert_received {:renewed_csr, ^pem}
    assert retry.private_key_pem == replacement.private_key_pem
  end

  test "an expired staged leaf retries a transport failure with backoff, but not a denial",
       %{tmp_dir: dir, now: now, ca: ca, ca_key: ca_key} do
    {:ok, old} = IdentityStore.load(dir)

    assert {:ok, request} =
             IdentityStore.begin_renewal(dir, old, fn ->
               TLSIdentity.generate(%{
                 "subject" => %{"O" => "SecretHub Agents", "CN" => @agent_id}
               })
             end)

    {:ok, csr} = X509.CSR.from_pem(request.csr_pem)
    expired = issue(X509.CSR.public_key(csr), ca, ca_key, now, -4_000, -10)
    expired_pem = X509.Certificate.to_pem(expired)

    assert {:ok, replacement} =
             IdentityStore.save_renewal(dir, old, request.csr_pem, expired_pem, %{})

    {:ok, replacement_key} = X509.PrivateKey.from_pem(replacement.private_key_pem)

    assert {:ok, state} =
             Connection.init(
               agent_id: @agent_id,
               core_url: "wss://core.example",
               cert_pem: expired_pem,
               private_key: replacement_key,
               ca_pem: old.ca_chain_pem,
               state_dir: dir
             )

    assert_received :connect
    assert {:noreply, probing} = Connection.handle_info(:connect, state)
    assert probing.cert_pem == old.certificate_pem
    assert probing.renewal_fallback.certificate_pem == expired_pem
    assert {:ok, ^replacement} = IdentityStore.load(dir)
    assert_received :connect

    # A lost transport says nothing about whether Core authorizes the old leaf.
    channel = self()

    assert {:noreply, retry} =
             Connection.handle_info({:chan_close, channel, :closed}, %{
               probing
               | channel: channel
             })

    assert retry.cert_pem == expired_pem
    assert retry.private_key == replacement_key
    assert retry.renewal_fallback == nil
    assert {:ok, ^replacement} = IdentityStore.load(dir)
    timer = retry.reconnect_timer
    assert is_integer(Process.cancel_timer(timer))
    assert {:noreply, retry} = Connection.handle_info({:timeout, timer, :reconnect}, retry)
    assert_received :connect
    assert {:noreply, probing_again} = Connection.handle_info(:connect, retry)
    assert probing_again.cert_pem == old.certificate_pem
    assert probing_again.retry_count > probing.retry_count
    assert_received :connect

    assert {:noreply, denied} =
             Connection.handle_info({:chan_close, channel, :unauthorized}, %{
               probing_again
               | channel: channel
             })

    assert denied.cert_pem == expired_pem
    assert denied.renewal_fallback == :attempted
    assert {:ok, ^replacement} = IdentityStore.load(dir)
    Process.cancel_timer(denied.reconnect_timer)
  end

  defp issue(public_key, ca, ca_key, now, from, until) do
    X509.Certificate.new(public_key, @subject, ca, ca_key,
      validity: Validity.new(DateTime.add(now, from, :second), DateTime.add(now, until, :second)),
      extensions: [
        basic_constraints: Extension.basic_constraints(false),
        key_usage: Extension.key_usage([:digitalSignature]),
        ext_key_usage: Extension.ext_key_usage([:clientAuth]),
        subject_alt_name: Extension.subject_alt_name(@sans)
      ]
    )
  end
end
