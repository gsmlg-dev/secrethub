Code.require_file("../../../secrethub_agent/test/support/caddy_http_auth.exs", __DIR__)

defmodule SecretHub.E2E.CoreAgentFlowTest do
  @moduledoc """
  End-to-end test: validates the full SecretHub Core <-> Agent lifecycle.

  Requires PostgreSQL. Excluded from default test suite.

    mix test apps/secrethub_web/test/e2e/ --include e2e          # run E2E only
    mix test apps/secrethub_web/test/e2e/ --include e2e --trace  # verbose output
  """
  use ExUnit.Case, async: false

  @moduletag :e2e

  import Phoenix.ConnTest, except: [connect: 2]
  import Phoenix.ChannelTest
  import ExUnit.CaptureIO
  import SecretHub.Core.VaultTestHelpers, only: [await_vault_state: 1]

  alias SecretHub.Agent.{
    Cache,
    CertVerifier,
    Connection,
    IdentityStore,
    RuntimeBootstrapper,
    TrustedConnection,
    UDSServer
  }

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.CaddyHTTPAuthTest
  alias SecretHub.Agent.HostCredentials.{HTTPAuth, Provider}
  alias SecretHub.Core.Agents.{ConnectionManager, Enrollment}
  alias SecretHub.Core.HostCredentials.Management, as: CredentialManagement
  alias SecretHub.Core.PKI.{AppCertificates, CA, CSR, Issuer}
  alias SecretHub.Core.{Agents, Apps, Policies, Secrets, UpgradeGates}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.RuntimeDatabaseFixture
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.E2E.Helpers
  alias SecretHub.Shared.Crypto.AgentCSRProof
  alias SecretHub.Shared.Schemas.{AgentEnrollment, Certificate}

  alias SecretHub.Web.{
    AgentChannel,
    AgentEndpoint,
    AgentRuntimeChannel,
    AgentTrustedSocket,
    UnifiedAgentTLSFixture,
    UserSocket
  }

  alias SecretHub.Web.AgentEndpointManager
  alias X509.Certificate.{Extension, Validity}

  @endpoint SecretHub.Web.Endpoint
  @cli_timeout 20_000

  @pending_attrs %{
    hostname: "e2e-runtime-01",
    fqdn: "e2e-runtime-01.internal.example",
    machine_id: "e2e-runtime-machine",
    os: "linux",
    arch: "x86_64",
    agent_version: "1.2.3",
    ssh_host_key_algorithm: "rsa",
    capabilities: %{"templates" => true}
  }

  # ─── Setup ─────────────────────────────────────────────────

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    RuntimeDatabaseFixture.setup(tags, default_repo: true)
    ensure_current_audit_partition!()

    # Each fresh Core fixture has its own loopback authentication budget.
    :ets.delete(:rate_limiter_table, {:auth, "127.0.0.1"})
    on_exit(fn -> :ets.delete(:rate_limiter_table, {:auth, "127.0.0.1"}) end)

    if pid = Process.whereis(SealState), do: GenServer.stop(pid, :normal, 5_000)
    if pid = Process.whereis(ConnectionManager), do: GenServer.stop(pid, :normal, 5_000)
    start_supervised!(SealState)
    start_supervised!({ConnectionManager, name: ConnectionManager})
    :ok = await_vault_state(:not_initialized)

    # ── Phase 1: Initialize and unseal vault ──
    {_conn, init_resp} = Helpers.init_vault(5, 3)
    shares = init_resp["shares"]
    _unseal_resp = Helpers.unseal_vault(shares, 3)
    :ok = await_vault_state(:unsealed)

    # ── Phase 2: Create AppRole and bootstrap agent ──
    {role_id, secret_id} =
      Helpers.create_approle("e2e-test-role", secret_id_num_uses: 0, secret_id_ttl: 3600)

    agent = Helpers.bootstrap_agent(role_id, secret_id)

    # ── Phase 3: Create policy and attach it to both auth paths ──
    policy = Helpers.create_and_link_policy(agent)
    Helpers.attach_policy_to_approle(role_id, [policy.name])

    # ── Phase 4: Login via REST to get agent_auth token ──
    {200, login_resp} = Helpers.approle_login(role_id, secret_id)
    token = login_resp["token"]

    # ── Phase 5: Create a secret for WebSocket tests ──
    # Done here instead of in individual tests to avoid ConnTest HTTP
    # response messages polluting the test process mailbox during
    # ChannelTest assertions.
    Helpers.write_secret(token, "e2e/ws/test-secret", %{"value" => "ws-test-value"})

    {:ok,
     %{
       shares: shares,
       role_id: role_id,
       secret_id: secret_id,
       token: token,
       agent: agent,
       agent_id: agent.agent_id
     }}
  end

  # ─── Scenario 1: Vault Init & Unseal ──────────────────────

  test "S1: vault is initialized and unsealed", _context do
    status = Helpers.seal_status()

    assert status["initialized"] == true
    assert status["sealed"] == false
  end

  # ─── Scenario 2: AppRole Auth ──────────────────────────────

  test "S2: AppRole login returns a valid token", %{
    role_id: role_id,
    secret_id: secret_id,
    token: token
  } do
    # Verify the token from setup is valid
    assert is_binary(token)
    assert byte_size(token) > 20

    # Verify a fresh login also works (secret_id_num_uses: 0 = unlimited)
    {status, resp} = Helpers.approle_login(role_id, secret_id)
    assert status == 200
    assert is_binary(resp["token"])

    # Verify the token can authenticate against a protected endpoint.
    # A 404 (not found) or 200 is fine — 401 means the token is invalid.
    conn =
      Helpers.authed_conn(resp["token"])
      |> get("/v1/secret/data/e2e/nonexistent")

    assert conn.status in [200, 404]
  end

  # ─── Scenario 3: Secret CRUD ───────────────────────────────

  test "S3: store and retrieve a static secret", %{token: token} do
    secret_data = %{"username" => "e2e-user", "password" => "s3cr3t-hunter2"}

    # Write secret
    {write_status, _write_resp} = Helpers.write_secret(token, "e2e/db/password", secret_data)
    assert write_status == 200

    # Read it back
    {200, read_resp} = Helpers.read_secret(token, "e2e/db/password")

    assert read_resp["data"]["username"] == "e2e-user"
    assert read_resp["data"]["password"] == "s3cr3t-hunter2"
    assert is_map(read_resp["metadata"])
  end

  # ─── Scenario 4: Agent WebSocket ───────────────────────────

  test "S4: legacy agent WebSocket rejects direct runtime joins", %{agent_id: agent_id} do
    # Flush any leftover messages from HTTP calls in previous tests
    flush_mailbox()

    # Connect through the legacy socket. Runtime joins belong on AgentTrustedSocket.
    {:ok, socket} = connect(UserSocket, %{})

    assert {:error, %{reason: "trusted_runtime_requires_mtls"}} =
             subscribe_and_join(socket, AgentChannel, "agent:runtime", %{
               "agent_id" => agent_id
             })
  end

  # ─── Scenario 5: Reconnection ──────────────────────────────

  test "S5: trusted runtime agent recovers from disconnection" do
    flush_mailbox()
    Process.flag(:trap_exit, true)

    %{certificate: certificate, cert_der: cert_der, enrollment: enrollment} =
      issue_valid_agent_certificate!()

    agent_id = enrollment.agent_id

    # First connection
    socket1 = trusted_agent_socket(cert_der)

    {:ok, reply, socket1} =
      subscribe_and_join(socket1, AgentRuntimeChannel, "agent:runtime", %{})

    assert reply.status == "accepted"
    assert reply.agent_id == agent_id
    assert reply.certificate_serial == certificate.serial_number
    assert reply.certificate_fingerprint == certificate.fingerprint
    assert reply.certificate_id == certificate.id
    assert socket1.assigns.agent_id == agent_id

    ref = push(socket1, "agent:heartbeat", %{})
    assert_reply ref, :ok, %{status: "alive"}, 5_000

    # Disconnect
    leave(socket1)
    flush_mailbox()
    Process.sleep(200)

    # Reconnect
    socket2 = trusted_agent_socket(cert_der)

    {:ok, reply, socket2} =
      subscribe_and_join(socket2, AgentRuntimeChannel, "agent:runtime", %{})

    assert reply.status == "accepted"
    assert reply.agent_id == agent_id
    assert reply.certificate_serial == certificate.serial_number
    assert reply.certificate_fingerprint == certificate.fingerprint
    assert reply.certificate_id == certificate.id
    assert socket2.assigns.agent_id == agent_id

    # Verify still works after reconnection
    ref = push(socket2, "agent:heartbeat", %{})
    assert_reply ref, :ok, %{status: "alive"}, 5_000

    leave(socket2)
    flush_mailbox()
    Process.flag(:trap_exit, false)
  end

  test "operator disconnect allows rejoin but revocation blocks the same certificate" do
    previous = Process.flag(:trap_exit, true)

    try do
      %{certificate: cert, cert_der: der, enrollment: enrollment} =
        issue_valid_agent_certificate!()

      id = enrollment.agent_id
      first = monitor_trusted_channel(der, id)
      assert {:ok, :requested} = Agents.request_disconnect(id)
      assert_receive {:DOWN, ^first, :process, _, _}, 5_000
      refute ConnectionManager.connected?(id)
      assert Agents.get_agent(id).status == :disconnected
      refute Repo.get!(Certificate, cert.id).revoked

      second = monitor_trusted_channel(der, id)
      assert :ok = Agents.authorize_runtime(id, cert.id)
      assert {:ok, %{status: :revoked}} = Agents.revoke_agent(id, "management")
      assert_receive {:DOWN, ^second, :process, _, _}, 5_000
      refute ConnectionManager.connected?(id)
      assert Agents.get_agent(id).status == :revoked
      assert Repo.get!(Certificate, cert.id).revoked
      assert {:error, _} = Agents.authorize_runtime(id, cert.id)
      assert {:error, :revoked} = SecretHub.Core.PKI.Verifier.verify_agent_certificate(der)
    after
      Process.flag(:trap_exit, previous)
    end
  end

  defp monitor_trusted_channel(der, id) do
    socket = trusted_agent_socket(der)

    assert {:ok, %{agent_id: ^id}, _} =
             subscribe_and_join(socket, AgentRuntimeChannel, "agent:runtime", %{})

    assert {:ok, %{socket_pid: pid}} = ConnectionManager.get_connection(id)
    Process.monitor(pid)
  end

  # ─── Scenario 6: Trusted Runtime Data Transfer ─────────────

  test "S6: trusted runtime transfers secret data over mTLS channel" do
    flush_mailbox()

    %{cert_der: cert_der, enrollment: enrollment} = issue_valid_agent_certificate!()
    secret_path = "e2e.runtime.transfer.#{System.unique_integer([:positive])}"

    secret_data = %{
      "username" => "runtime-user",
      "password" => "runtime-pass",
      "token" => "runtime-token-#{System.unique_integer([:positive])}"
    }

    create_runtime_readable_secret!(enrollment.agent_id, secret_path, secret_data)

    socket = trusted_agent_socket(cert_der)

    {:ok, reply, socket} =
      subscribe_and_join(socket, AgentRuntimeChannel, "agent:runtime", %{})

    assert reply.status == "accepted"
    assert reply.agent_id == enrollment.agent_id

    ref = push(socket, "secret:read", %{"path" => secret_path})
    assert_reply ref, :ok, %{path: ^secret_path, data: ^secret_data}, 5_000

    leave(socket)
    flush_mailbox()
  end

  # ─── Scenario 7: Audit Trail ───────────────────────────────

  test "S7: audit log records operations with hash chain" do
    # Query all audit logs generated during this E2E run
    logs = Helpers.query_audit_logs()

    # We should have at least: vault_initialized, approle_created, approle_login_success,
    # secret.created, secret.accessed
    assert length(logs) >= 3, "Expected at least 3 audit log entries, got #{length(logs)}"

    # Verify event types exist
    event_types = Enum.map(logs, & &1.event_type)

    # Check that some expected events were logged
    assert "approle_login_success" in event_types or
             "approle_created" in event_types,
           "Expected AppRole events in audit log, got: #{inspect(event_types)}"

    # Verify hash chain integrity where hashes exist
    logs_with_hashes =
      Enum.filter(logs, fn log ->
        log.current_hash != nil and log.current_hash != ""
      end)

    if length(logs_with_hashes) >= 2 do
      logs_with_hashes
      |> Enum.chunk_every(2, 1, :discard)
      |> Enum.each(fn [prev, curr] ->
        if curr.previous_hash != nil do
          assert curr.previous_hash == prev.current_hash,
                 "Hash chain broken at sequence #{curr.sequence_number}: " <>
                   "previous_hash #{inspect(curr.previous_hash)} != " <>
                   "current_hash #{inspect(prev.current_hash)}"
        end
      end)
    end
  end

  # ─── Scenario 9: Real mTLS Transport ───────────────────────
  #
  # Unlike S5/S6, which inject peer_data into ChannelTest, this scenario
  # boots the real AgentEndpoint TLS listener and connects through the
  # Agent's actual WebSocket client, exercising certificate chain
  # validation on both sides of a real socket.

  @tag :tmp_dir
  test "S9: agent connects through the real mTLS endpoint and joins runtime", %{tmp_dir: tmp_dir} do
    flush_mailbox()
    Process.flag(:trap_exit, true)

    %{certificate: certificate, enrollment: enrollment, tls_private_key: tls_private_key} =
      issue_valid_agent_certificate!()

    secret_path = "e2e.runtime.real.#{System.unique_integer([:positive])}"
    secret_data = %{"value" => "real-runtime-value-#{System.unique_integer([:positive])}"}
    create_runtime_readable_secret!(enrollment.agent_id, secret_path, secret_data)

    previous_dev_mode = Application.get_env(:secrethub_web, :dev_mode)
    previous_endpoint = Application.get_env(:secrethub_web, :agent_trusted_endpoint)
    previous_endpoint_config = Application.get_env(:secrethub_web, SecretHub.Web.AgentEndpoint)
    endpoint_url = "wss://localhost:0/agent/socket/websocket"

    Application.put_env(:secrethub_web, :dev_mode, true)
    Application.put_env(:secrethub_web, :agent_trusted_endpoint, endpoint_url)

    on_exit(fn ->
      Application.put_env(:secrethub_web, :dev_mode, previous_dev_mode || false)

      restore_app_env(:secrethub_web, :agent_trusted_endpoint, previous_endpoint)

      Supervisor.terminate_child(SecretHub.Web.Supervisor, SecretHub.Web.AgentEndpoint)
      Supervisor.delete_child(SecretHub.Web.Supervisor, SecretHub.Web.AgentEndpoint)
      restore_app_env(:secrethub_web, SecretHub.Web.AgentEndpoint, previous_endpoint_config)
    end)

    assert :ok = AgentEndpointManager.ensure_started()
    assert {:ok, {_address, port}} = SecretHub.Web.AgentEndpoint.server_info(:https)
    endpoint_url = "wss://localhost:#{port}/agent/socket/websocket"

    {:ok, ca_chain_pem} = CA.get_ca_chain()
    test_pid = self()

    connect_info = %{
      "trusted_websocket_endpoint" => endpoint_url,
      "expected_core_server_name" => "localhost",
      "core_ca_cert_pem" => ca_chain_pem
    }

    state_dir =
      persist_agent_identity!(tmp_dir, enrollment, certificate, tls_private_key, connect_info)

    {:ok, conn} =
      TrustedConnection.start_link(
        agent_id: enrollment.agent_id,
        state_dir: state_dir,
        connect_info: connect_info,
        certificate_pem: certificate.certificate_pem,
        private_key_pem: X509.PrivateKey.to_pem(tls_private_key),
        on_runtime_accepted: fn payload -> send(test_pid, {:runtime_accepted, payload}) end
      )

    assert_receive {:runtime_accepted, payload}, 15_000

    assert payload["status"] == "accepted"
    assert payload["agent_id"] == enrollment.agent_id
    assert payload["certificate_serial"] == certificate.serial_number
    assert payload["certificate_fingerprint"] == certificate.fingerprint

    assert {:ok, response} = Connection.get_static_secret(conn, secret_path, 5_000)
    assert runtime_secret_data(response) == secret_data

    GenServer.stop(conn)
    flush_mailbox()
    Process.flag(:trap_exit, false)
  end

  @tag :tmp_dir
  @tag timeout: 90_000
  test "Agent automatically rotates a near-expiry client certificate over real mTLS", %{
    tmp_dir: tmp_dir
  } do
    on_exit(fn -> File.rm_rf!(tmp_dir) end)

    %{
      certificate: previous,
      enrollment: enrollment,
      pending_token: pending_token,
      tls_private_key: key
    } =
      issue_valid_agent_certificate!(due_for_renewal: true)

    agent_id = enrollment.agent_id
    original = Agents.get_agent(agent_id)
    assert original.certificate_id == previous.id
    secret_path = "e2e.runtime.rotation.#{System.unique_integer([:positive])}"
    secret_data = %{"value" => "certificate rotation test"}
    create_runtime_readable_secret!(agent_id, secret_path, secret_data)

    {fixture, port} = start_loopback_agent_endpoint!(tmp_dir)
    assert {:ok, connect_info} = Enrollment.connect_info(enrollment.id, pending_token)
    connect_info = Map.new(connect_info, fn {k, v} -> {Atom.to_string(k), v} end)
    state_dir = persist_agent_identity!(tmp_dir, enrollment, previous, key, connect_info)

    old_tls = [
      certfile:
        to_charlist(private_fixture_file!(tmp_dir, "old-client.pem", previous.certificate_pem)),
      keyfile:
        to_charlist(
          private_fixture_file!(tmp_dir, "old-client-key.pem", X509.PrivateKey.to_pem(key))
        )
    ]

    assert {:ok, peer} = UnifiedAgentTLSFixture.connect(fixture, port, old_tls)
    assert UnifiedAgentTLSFixture.upgrade(peer) =~ "HTTP/1.1 101"
    serial = previous.serial_number

    assert [
             _,
             _,
             "agent:runtime",
             "phx_reply",
             %{
               "status" => "ok",
               "response" => %{"agent_id" => ^agent_id, "certificate_serial" => ^serial}
             }
           ] =
             UnifiedAgentTLSFixture.join_runtime(peer)

    assert {:ok, %{status: :finalized}} =
             Enrollment.finalize(enrollment.id, pending_token, %{"status" => "trusted_connected"})

    :ok = :ssl.close(peer)

    start_supervised!({Task.Supervisor, name: SecretHub.Agent.HostCredentials.Tasks})
    options = [core_url: "https://localhost:#{port}", state_dir: state_dir]
    start_supervised!({RuntimeBootstrapper, options})

    {renewed, live} =
      await!("a replacement certificate authenticated the same Agent", 15_000, fn ->
        agent = Agents.get_agent(agent_id)

        with true <- agent.certificate_id != previous.id,
             {:ok, %{metadata: %{certificate_id: cert_id}} = live} <-
               ConnectionManager.get_connection(agent_id),
             true <- cert_id == agent.certificate_id do
          {Repo.get!(Certificate, cert_id), live}
        else
          _not_yet -> nil
        end
      end)

    assert {:ok, material} = IdentityStore.load(state_dir)
    assert material.agent_id == agent_id
    assert material.certificate_pem == renewed.certificate_pem
    assert material.ca_chain_pem == connect_info["core_ca_cert_pem"]
    assert live.metadata.certificate_fingerprint == renewed.fingerprint
    assert live.cert_serial == renewed.serial_number
    assert renewed.entity_id == agent_id
    assert renewed.enrollment_id == enrollment.id
    refute renewed.fingerprint == previous.fingerprint
    refute renewed.serial_number == previous.serial_number
    assert DateTime.compare(renewed.valid_until, previous.valid_until) == :gt
    renewed_key = X509.PrivateKey.from_pem!(material.private_key_pem) |> X509.PublicKey.derive()

    assert renewed_key ==
             X509.Certificate.public_key(X509.Certificate.from_pem!(material.certificate_pem))

    refute renewed_key == X509.PublicKey.derive(key)

    assert {:ok, old_peer} = UnifiedAgentTLSFixture.connect(fixture, port, old_tls)
    assert UnifiedAgentTLSFixture.upgrade(old_peer) =~ "HTTP/1.1 403"
    :ok = :ssl.close(old_peer)

    await!("a heartbeat on the rotated runtime session", 35_000, fn ->
      case ConnectionManager.get_connection(agent_id) do
        {:ok, %{socket_pid: pid, last_seen_at: seen}} ->
          pid == live.socket_pid && DateTime.compare(seen, live.connected_at) == :gt

        _disconnected ->
          false
      end
    end)

    assert {:ok, response} = Connection.get_static_secret(Connection, secret_path, 5_000)
    assert runtime_secret_data(response) == secret_data

    # Stop the runtime connection as well as the bootstrapper to match a full
    # Agent service restart. The persisted certificate is the only handoff.
    :ok = stop_supervised(RuntimeBootstrapper)
    :ok = stop_registered_process(Connection)
    assert Process.whereis(Connection) == nil
    start_supervised!({RuntimeBootstrapper, options})

    await!("a fresh connection after restarting with the stored certificate", 10_000, fn ->
      case ConnectionManager.get_connection(agent_id) do
        {:ok, %{socket_pid: pid, cert_serial: serial}} ->
          pid != live.socket_pid && serial == renewed.serial_number

        _disconnected ->
          false
      end
    end)

    assert {:ok, %{certificate_pem: certificate_pem}} = IdentityStore.load(state_dir)
    assert certificate_pem == renewed.certificate_pem
    assert Agents.get_agent(agent_id).id == original.id
    assert Enrollment.list_pending() == []
  end

  # ─── Scenario 10: CLI Against Core ─────────────────────────

  @core_cli_port 4674

  @tag :tmp_dir
  @tag timeout: 120_000
  test "S10: CLI logs in and reads a secret from Core", %{
    role_id: role_id,
    secret_id: secret_id,
    token: token,
    tmp_dir: tmp_dir
  } do
    server_url = start_core_http_endpoint!(@core_cli_port)
    home_dir = Path.join(tmp_dir, "cli-home")
    secret_path = "e2e/cli/core/#{System.unique_integer([:positive])}"
    cli_path = String.replace(secret_path, "/", ".")
    secret_data = %{"value" => "cli-core-value-#{System.unique_integer([:positive])}"}

    {200, _write_resp} = Helpers.write_secret(token, secret_path, secret_data)

    assert {_output, 0} = run_cli(["config", "set", "server_url", server_url], home_dir)

    assert {_output, 0} =
             run_cli(["login", "--role-id", role_id, "--secret-id", secret_id], home_dir)

    assert {output, 0} =
             run_cli(
               ["secret", "get", cli_path, "--server", server_url, "--format", "json"],
               home_dir
             )

    expected_value = secret_data["value"]
    assert %{"value" => ^expected_value} = Jason.decode!(output)
  end

  # ─── Scenario 11: CLI Against Local Agent ──────────────────

  @tag :tmp_dir
  @tag timeout: 120_000
  test "S11: CLI reads a secret from the local Agent backed by Core runtime", %{
    tmp_dir: tmp_dir
  } do
    flush_mailbox()
    stop_registered_process(Connection)
    stop_registered_process(Cache)
    stop_registered_process(UDSServer)
    Process.flag(:trap_exit, true)

    %{certificate: certificate, enrollment: enrollment, tls_private_key: tls_private_key} =
      issue_valid_agent_certificate!()

    secret_path = "e2e.cli.agent.#{System.unique_integer([:positive])}"
    secret_data = %{"value" => "cli-agent-value-#{System.unique_integer([:positive])}"}
    create_runtime_readable_secret!(enrollment.agent_id, secret_path, secret_data)

    previous_dev_mode = Application.get_env(:secrethub_web, :dev_mode)
    previous_endpoint = Application.get_env(:secrethub_web, :agent_trusted_endpoint)
    previous_endpoint_config = Application.get_env(:secrethub_web, SecretHub.Web.AgentEndpoint)
    endpoint_url = "wss://localhost:0/agent/socket/websocket"

    Application.put_env(:secrethub_web, :dev_mode, true)
    Application.put_env(:secrethub_web, :agent_trusted_endpoint, endpoint_url)

    socket_path =
      Path.join(System.tmp_dir!(), "sh_e2e_#{System.unique_integer([:positive])}.sock")

    on_exit(fn ->
      Application.put_env(:secrethub_web, :dev_mode, previous_dev_mode || false)

      restore_app_env(:secrethub_web, :agent_trusted_endpoint, previous_endpoint)

      Supervisor.terminate_child(SecretHub.Web.Supervisor, SecretHub.Web.AgentEndpoint)
      Supervisor.delete_child(SecretHub.Web.Supervisor, SecretHub.Web.AgentEndpoint)
      restore_app_env(:secrethub_web, SecretHub.Web.AgentEndpoint, previous_endpoint_config)
      stop_registered_process(UDSServer)
      stop_registered_process(Cache)
      stop_registered_process(Connection)
      File.rm(socket_path)
    end)

    assert :ok = AgentEndpointManager.ensure_started()
    assert {:ok, {_address, port}} = SecretHub.Web.AgentEndpoint.server_info(:https)
    endpoint_url = "wss://localhost:#{port}/agent/socket/websocket"

    {:ok, ca_chain_pem} = CA.get_ca_chain()
    test_pid = self()

    connect_info = %{
      "trusted_websocket_endpoint" => endpoint_url,
      "expected_core_server_name" => "localhost",
      "core_ca_cert_pem" => ca_chain_pem
    }

    state_dir =
      persist_agent_identity!(tmp_dir, enrollment, certificate, tls_private_key, connect_info)

    start_supervised!({SecretHub.Agent.AccessAudit.Journal, state_dir: state_dir})
    start_supervised!(CertVerifier)
    start_supervised!(Cache)

    start_supervised!(
      {UDSServer, socket_path: socket_path, state_dir: state_dir, request_timeout: 15_000}
    )

    {:ok, conn} =
      TrustedConnection.start_link(
        agent_id: enrollment.agent_id,
        state_dir: state_dir,
        connect_info: connect_info,
        certificate_pem: certificate.certificate_pem,
        private_key_pem: X509.PrivateKey.to_pem(tls_private_key),
        on_runtime_accepted: fn payload -> send(test_pid, {:runtime_accepted, payload}) end
      )

    assert_receive {:runtime_accepted, %{"agent_id" => agent_id}}, 15_000
    assert agent_id == enrollment.agent_id

    {app_cert_path, app_key_path} =
      write_app_certificate!(tmp_dir, enrollment.agent_id, secret_path)

    assert {:ok, _} = UpgradeGates.verify_typed_runtime_authorization(actor_id: "operator:e2e")
    home_dir = Path.join(tmp_dir, "cli-home")
    expected_value = secret_data["value"]

    assert {local_output, 0} =
             run_cli(
               ["secret", "get", secret_path, "--agent-socket", socket_path, "--format", "json"],
               home_dir
             )

    assert %{"value" => ^expected_value} = Jason.decode!(local_output)
    assert {:ok, %{auth_successes: 0, auth_failures: 0}} = UDSServer.get_stats()

    assert {output, 0} =
             run_cli(
               [
                 "secret",
                 "get",
                 secret_path,
                 "--agent-socket",
                 socket_path,
                 "--agent-cert",
                 app_cert_path,
                 "--agent-key",
                 app_key_path,
                 "--format",
                 "json"
               ],
               home_dir
             )

    assert %{"value" => ^expected_value} = Jason.decode!(output)
    assert {:ok, %{auth_successes: 1, auth_failures: 0}} = UDSServer.get_stats()

    GenServer.stop(conn)
    flush_mailbox()
    Process.flag(:trap_exit, false)
  end

  @tag :tmp_dir
  test "owner publication reconciles a committed CAS update after its acknowledgment is lost", %{
    tmp_dir: tmp_dir
  } do
    %{certificate: certificate, enrollment: enrollment, tls_private_key: key} =
      issue_valid_agent_certificate!()

    path = "e2e.owner.publication.#{System.unique_integer([:positive])}"
    agent = Agents.get_agent(enrollment.agent_id)

    assert {:ok, _policy} =
             Policies.create_policy(%{
               name: path,
               policy_document: %{
                 "version" => "1.0",
                 "allowed_secrets" => [path],
                 "allowed_operations" => ["secret_write"]
               },
               entity_bindings: ["agent:" <> agent.id]
             })

    assert {:ok, _} = UpgradeGates.verify_typed_runtime_authorization(actor_id: "operator:e2e")
    socket = start_owner_publication!(tmp_dir, enrollment, certificate, key)

    assert %{"status" => "ok", "data" => %{"status" => "created", "version" => 1}} =
             publish_secret!(socket, path, %{"value" => "fixture-initial"})

    competing_values = [%{"value" => "fixture-writer-one"}, %{"value" => "fixture-writer-two"}]

    writers =
      Enum.map(competing_values, fn data ->
        Task.async(fn ->
          receive do
            :publish -> publish_secret!(socket, path, data, 1)
          end
        end)
      end)

    Enum.each(writers, &send(&1.pid, :publish))
    replies = writers |> Task.await_many(10_000) |> Enum.sort_by(& &1["status"])

    assert [
             %{"status" => "error", "error" => %{"code" => "CONFLICT"}},
             %{"status" => "ok", "data" => %{"status" => "updated", "version" => 2}}
           ] = replies

    assert {:ok, winner, %{version: 2}} = Secrets.read_decrypted(path)
    assert winner in competing_values

    assert %{"status" => "ok", "data" => %{"status" => "unchanged", "version" => 2}} =
             publish_secret!(socket, path, winner, 2)

    assert %{"status" => "error", "error" => %{"code" => "CONFLICT"}} =
             publish_secret!(socket, path, winner, 1)

    ref = make_ref()
    hook = {:hold_static_write_ack, ref}

    :ok =
      :telemetry.attach(
        hook,
        [:phoenix, :channel_handled_in],
        &__MODULE__.hold_static_write_ack/4,
        %{owner: self(), path: path, ref: ref}
      )

    on_exit(fn -> :telemetry.detach(hook) end)

    committed = %{"value" => "fixture-committed-without-ack"}
    publisher = Task.async(fn -> publish_secret!(socket, path, committed, 2) end)

    assert_receive {:static_write_ack_held, ^ref, channel}, 7_000
    assert {:ok, ^committed, %{id: secret_id, version: 3}} = Secrets.read_decrypted(path)
    assert Task.yield(publisher, 0) == nil

    assert %{"status" => "error", "error" => %{"code" => "UNCONFIRMED"}} =
             Task.await(publisher, 10_000)

    monitor = Process.monitor(channel)
    Process.exit(channel, :kill)
    assert_receive {:DOWN, ^monitor, :process, ^channel, :killed}, 5_000

    assert {:ok, ^committed, %{version: 3}} = Secrets.read_decrypted(path)

    assert [%{version_number: 2}, %{version_number: 1}] = Secrets.list_secret_versions(secret_id)
  end

  @tag :tmp_dir
  @tag :caddy_http_auth
  @tag timeout: 120_000
  @tag skip:
         if(is_nil(System.get_env("SECRETHUB_TEST_AUTH_CADDY")),
           do: "requires a Caddy build with the SecretHub HTTP authentication plugin",
           else: false
         )
  test "Caddy uses real Core bindings for authentication, disable and rotation", %{
    tmp_dir: tmp_dir
  } do
    %{certificate: certificate, enrollment: enrollment, tls_private_key: key} =
      issue_valid_agent_certificate!()

    agent = Agents.get_agent(enrollment.agent_id)
    password = "e2e-caddy-initial-password"
    rotated_password = "e2e-caddy-rotated-password"
    assert {:ok, verifier} = HTTPAuth.hash_password(password)
    assert {:ok, rotated_verifier} = HTTPAuth.hash_password(rotated_password)

    entries =
      for mode <- ["basic", "proxy"],
          do: caddy_auth_binding!(agent, mode, verifier)

    assert {:ok, _} = UpgradeGates.verify_typed_runtime_authorization(actor_id: "operator:e2e")
    _agent_socket = start_owner_publication!(tmp_dir, enrollment, certificate, key)
    assert "host_credentials_v1" in Agents.get_agent(enrollment.agent_id).runtime_capabilities

    root =
      Path.join(System.tmp_dir!(), "shauth_#{Base.url_encode64(:crypto.strong_rand_bytes(9))}")

    directory = Path.join(root, "secrethub-credentials")
    File.mkdir!(root)
    on_exit(fn -> File.rm_rf!(root) end)
    File.chmod!(root, 0o700)
    File.mkdir!(directory)
    File.chmod!(directory, 0o700)
    {:ok, %{uid: uid}} = File.stat("/proc/self")

    config = %{
      socket_dir: directory,
      allowed_uids: [uid],
      endpoints:
        Enum.map(entries, fn entry ->
          %{name: entry.mode, entry_id: entry.binding.id, field: "http_#{entry.mode}", units: []}
        end)
    }

    start_supervised!({Provider, config: config})
    binary = System.fetch_env!("SECRETHUB_TEST_AUTH_CADDY")

    for entry <- entries do
      challenge = if entry.mode == "basic", do: 401, else: 407
      socket = Path.join(directory, "#{entry.mode}.sock")

      CaddyHTTPAuthTest.run(binary, entry.mode, socket, fn request ->
        assert request.(nil) == challenge
        assert request.("wrong-password") == challenge
        assert request.(password) == 204
        assert {:ok, _} = CredentialManagement.disable_reference(entry.binding.id, "operator:e2e")
        assert request.(password) == 503
        assert {:ok, _} = CredentialManagement.enable_reference(entry.binding.id, "operator:e2e")
        assert request.(password) == 204

        assert {:ok, _} =
                 Secrets.update_secret(entry.source.id, %{
                   "secret_data" => %{
                     "document" => caddy_auth_document(entry.mode, rotated_verifier)
                   }
                 })

        assert request.(password) == challenge
        assert request.(rotated_password) == 204
      end)
    end

    assert {:ok, events} = Journal.batch()
    assert Enum.any?(events, &(&1["operation"] == "authenticate"))
    assert Enum.any?(events, &(&1["operation"] == "credential_read"))
    evidence = Jason.encode!(events)
    refute evidence =~ password
    refute evidence =~ rotated_password
    refute evidence =~ verifier
    refute evidence =~ rotated_verifier
  end

  # ─── Scenario 8: Health Endpoints ──────────────────────────

  test "S8: health endpoints respond" do
    {status, resp} = Helpers.check_health("/v1/sys/health")
    assert status == 200
    assert is_map(resp)

    {status, _resp} = Helpers.check_health("/v1/sys/health/ready")
    # 200 or 503 depending on vault state — both are valid responses
    assert status in [200, 503]

    {200, _resp} = Helpers.check_health("/v1/sys/health/live")
  end

  # ─── Private Helpers ───────────────────────────────────────

  @doc false
  def hold_static_write_ack(
        _,
        _,
        %{
          event: "secret:write",
          params: %{"path" => path, "expected_version" => 2},
          socket: %Phoenix.Socket{channel: AgentRuntimeChannel}
        },
        %{owner: owner, path: path, ref: ref}
      ) do
    # The Phoenix hook runs after handle_in commits and before it sends the reply.
    monitor = Process.monitor(owner)
    send(owner, {:static_write_ack_held, ref, self()})

    receive do
      {:DOWN, ^monitor, :process, ^owner, _} -> exit(:shutdown)
    after
      15_000 -> exit(:shutdown)
    end
  end

  def hold_static_write_ack(_, _, _, _), do: :ok

  defp caddy_auth_binding!(agent, mode, verifier) do
    path = "e2e.caddy.auth.#{mode}.#{System.unique_integer([:positive])}"

    assert {:ok, source} =
             Secrets.create_secret(%{
               name: "E2E Caddy #{mode}",
               secret_path: path,
               value_format: "structured",
               secret_data: %{"document" => caddy_auth_document(mode, verifier)}
             })

    assert {:ok, binding} =
             CredentialManagement.bind_reference(
               agent.id,
               %{
                 namespace: "generic",
                 service: "caddy-#{mode}",
                 account: "caddy-user",
                 secret_id: source.id,
                 value_field: "document"
               },
               "operator:e2e"
             )

    assert {:ok, _} =
             Policies.create_policy(%{
               name: path,
               policy_document: %{
                 "version" => "1.0",
                 "allowed_secrets" => [
                   "host-credentials.#{agent.id}.generic.#{binding.id}",
                   path
                 ],
                 "allowed_operations" => ~w(credential_read read)
               },
               entity_bindings: ["agent:" <> agent.id]
             })

    %{mode: mode, source: source, binding: binding}
  end

  defp caddy_auth_document(mode, verifier),
    do: Jason.encode!(%{version: 1, mode: mode, users: %{"caddy-user" => verifier}})

  defp start_owner_publication!(tmp_dir, enrollment, certificate, key) do
    {_fixture, port} = start_loopback_agent_endpoint!(tmp_dir)
    assert {:ok, ca_chain_pem} = CA.get_ca_chain()

    connect_info = %{
      "trusted_websocket_endpoint" => "wss://localhost:#{port}/agent/socket/websocket",
      "expected_core_server_name" => "localhost",
      "core_ca_cert_pem" => ca_chain_pem
    }

    state_dir = persist_agent_identity!(tmp_dir, enrollment, certificate, key, connect_info)
    socket_dir = Path.join(System.tmp_dir!(), "shpub_#{System.unique_integer([:positive])}")
    File.mkdir!(socket_dir)
    File.chmod!(socket_dir, 0o700)
    on_exit(fn -> File.rm_rf!(socket_dir) end)
    socket = Path.join(socket_dir, "agent.sock")
    start_supervised!({SecretHub.Agent.AccessAudit.Journal, state_dir: state_dir})
    start_supervised!({Task.Supervisor, name: SecretHub.Agent.HostCredentials.Tasks})
    start_supervised!(CertVerifier)
    start_supervised!(Cache)

    start_supervised!(
      {UDSServer, socket_path: socket, state_dir: state_dir, request_timeout: 2_500}
    )

    test_pid = self()

    assert {:ok, _connection} =
             TrustedConnection.start_link(
               agent_id: enrollment.agent_id,
               state_dir: state_dir,
               connect_info: connect_info,
               certificate_pem: certificate.certificate_pem,
               private_key_pem: X509.PrivateKey.to_pem(key),
               on_runtime_accepted: fn payload ->
                 send(test_pid, {:publication_runtime, payload})
               end
             )

    assert_receive {:publication_runtime, %{"runtime_capabilities" => capabilities}}, 15_000
    assert "secret_write_v1" in capabilities
    socket
  end

  defp publish_secret!(socket_path, path, data, expected_version \\ nil) do
    options = [:binary, packet: :line, active: false]
    assert {:ok, socket} = :gen_tcp.connect({:local, socket_path}, 0, options, 3_000)
    request_id = Ecto.UUID.generate()
    params = %{"path" => path, "data" => data}

    params =
      if expected_version, do: Map.put(params, "expected_version", expected_version), else: params

    request = %{request_id: request_id, action: "secret_put", params: params}

    try do
      assert :ok = :gen_tcp.send(socket, Jason.encode!(request) <> "\n")
      assert {:ok, frame} = :gen_tcp.recv(socket, 0, 8_000)
      assert %{"request_id" => ^request_id} = reply = Jason.decode!(frame)
      reply
    after
      :gen_tcp.close(socket)
    end
  end

  defp persist_agent_identity!(tmp_dir, enrollment, certificate, tls_private_key, connect_info) do
    state_dir = Path.join(tmp_dir, "agent-state")

    :ok =
      IdentityStore.write(state_dir, %{
        agent_id: enrollment.agent_id,
        certificate_pem: certificate.certificate_pem,
        private_key_pem: X509.PrivateKey.to_pem(tls_private_key),
        ca_chain_pem: connect_info["core_ca_cert_pem"],
        connect_info: connect_info,
        identity: %{"agent_id" => enrollment.agent_id}
      })

    state_dir
  end

  defp flush_mailbox do
    receive do
      _ -> flush_mailbox()
    after
      0 -> :ok
    end
  end

  defp ensure_current_audit_partition! do
    today = Date.utc_today()
    month = String.pad_leading(to_string(today.month), 2, "0")
    next_month_number = if today.month == 12, do: 1, else: today.month + 1
    next_year = if today.month == 12, do: today.year + 1, else: today.year
    next_month = String.pad_leading(to_string(next_month_number), 2, "0")
    partition_name = "audit_logs_y#{today.year}m#{month}"
    from_date = "#{today.year}-#{month}-01"
    to_date = "#{next_year}-#{next_month}-01"

    Ecto.Adapters.SQL.query!(Repo, """
    CREATE TABLE IF NOT EXISTS #{partition_name} PARTITION OF audit_logs
    FOR VALUES FROM ('#{from_date}') TO ('#{to_date}')
    """)
  end

  defp runtime_secret_data(%{"data" => data}), do: data
  defp runtime_secret_data(%{data: data}), do: data

  defp start_core_http_endpoint!(port) do
    Application.ensure_all_started(:inets)

    [spec] =
      Bandit.PhoenixAdapter.child_specs(SecretHub.Web.Endpoint,
        otp_app: :secrethub_web,
        http: [ip: {127, 0, 0, 1}, port: port, startup_log: false]
      )

    spec =
      Supervisor.child_spec(spec,
        id: {SecretHub.Web.Endpoint, :e2e_core_http, port},
        restart: :temporary
      )

    start_supervised!(spec)

    server_url = "http://127.0.0.1:#{port}"
    wait_for_http!(server_url <> "/v1/sys/health/live")
    server_url
  end

  defp wait_for_http!(url, attempts \\ 40)

  defp wait_for_http!(url, attempts) when attempts > 0 do
    case :httpc.request(:get, {String.to_charlist(url), []}, [], []) do
      {:ok, {{_, status, _}, _headers, _body}} when status in 200..399 ->
        :ok

      _other ->
        Process.sleep(100)
        wait_for_http!(url, attempts - 1)
    end
  end

  defp wait_for_http!(url, 0), do: flunk("HTTP endpoint did not start: #{url}")

  defp run_cli(args, home_dir) do
    config_dir = Path.join(home_dir, ".secrethub")
    File.mkdir_p!(config_dir)

    previous_test_mode = Application.get_env(:secrethub_cli, :test_mode)
    previous_config_dir = Application.get_env(:secrethub_cli, :config_dir)

    Application.put_env(:secrethub_cli, :test_mode, true)
    Application.put_env(:secrethub_cli, :config_dir, config_dir)

    task =
      Task.async(fn ->
        run_cli_in_process(args)
      end)

    try do
      case Task.yield(task, @cli_timeout) || Task.shutdown(task, :brutal_kill) do
        {:ok, result} ->
          result

        nil ->
          flunk("CLI command timed out after #{@cli_timeout}ms: #{Enum.join(args, " ")}")
      end
    after
      restore_app_env(:secrethub_cli, :test_mode, previous_test_mode)
      restore_app_env(:secrethub_cli, :config_dir, previous_config_dir)
    end
  end

  defp run_cli_in_process(args) do
    Process.delete(:cli_stdout)
    Process.delete(:cli_exit_code)

    stderr =
      capture_io(:stderr, fn ->
        stdout =
          capture_io(fn ->
            Process.put(:cli_exit_code, run_cli_main(args))
          end)

        Process.put(:cli_stdout, stdout)
      end)

    stdout = Process.delete(:cli_stdout) || ""
    code = Process.delete(:cli_exit_code) || 0

    {stdout <> stderr, code}
  end

  defp run_cli_main(args) do
    try do
      SecretHub.CLI.main(args)
      0
    catch
      :exit, {:shutdown, code} when is_integer(code) -> code
    end
  end

  defp restore_app_env(app, key, nil), do: Application.delete_env(app, key)

  defp restore_app_env(app, key, value) do
    Application.put_env(app, key, value)
  end

  defp write_app_certificate!(tmp_dir, agent_id, secret_path) do
    agent = Agents.get_agent(agent_id)

    {:ok, %{app: app, token: token}} =
      Apps.register_app(%{
        name: "e2e-cli-app-#{System.unique_integer([:positive])}",
        agent_id: agent.id
      })

    private_key = X509.PrivateKey.new_ec(:secp256r1)
    csr = private_key |> X509.CSR.new("/CN=untrusted") |> X509.CSR.to_pem()
    {:ok, issued} = AppCertificates.issue_from_bootstrap(token, csr, Ecto.UUID.generate())

    {:ok, _policy} =
      Policies.create_policy(%{
        name: "e2e-cli-app-read-#{app.id}",
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => [secret_path],
          "allowed_operations" => ["read"]
        },
        entity_bindings: ["application:" <> app.id]
      })

    cert_path = Path.join(tmp_dir, "app-client.pem")
    key_path = Path.join(tmp_dir, "app-client-key.pem")
    File.write!(cert_path, issued.certificate)
    File.write!(key_path, X509.PrivateKey.to_pem(private_key))
    File.chmod!(key_path, 0o600)
    {cert_path, key_path}
  end

  defp stop_registered_process(name) do
    case Process.whereis(name) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 1_000)
    end
  catch
    :exit, _reason -> :ok
  end

  defp trusted_agent_socket(cert_der) do
    assert {:ok, socket} =
             Phoenix.ChannelTest.connect(AgentTrustedSocket, %{},
               connect_info: %{peer_data: %{ssl_cert: cert_der}}
             )

    socket
  end

  defp issue_valid_agent_certificate!(opts \\ []) do
    ssh_private_key = :public_key.generate_key({:rsa, 2048, 65_537})
    ssh_public_key = :ssh_file.extract_public_key(ssh_private_key)
    tls_private_key = :public_key.generate_key({:rsa, 2048, 65_537})
    fingerprint = CSR.ssh_fingerprint(ssh_public_key)

    ca = generate_active_ca!()

    {:ok, %{enrollment: enrollment, pending_token: pending_token}} =
      @pending_attrs
      |> Map.put(:machine_id, "e2e-runtime-#{System.unique_integer([:positive])}")
      |> Map.put(:ssh_host_key_fingerprint, fingerprint)
      |> Map.put(:ssh_host_public_key, openssh_public_key(ssh_public_key))
      |> Enrollment.create_pending("203.0.113.10")

    {:ok, approved} = Enrollment.approve(enrollment.id, "operator-1")
    csr_pem = csr_pem_for_required_fields(tls_private_key, approved.required_csr_fields)

    proof =
      AgentCSRProof.sign(ssh_private_key, %{
        enrollment_id: approved.id,
        challenge: approved.required_csr_fields["challenge"],
        csr_pem: csr_pem
      })

    %{certificate: certificate, enrollment: issued} =
      case Enrollment.submit_csr(approved.id, pending_token, %{
             "csr_pem" => csr_pem,
             "ssh_proof" => proof
           }) do
        {:ok, result} ->
          result

        {:error, reason} ->
          enrollment = Repo.get!(AgentEnrollment, approved.id)

          flunk(
            "CSR submission failed: #{inspect(reason)} #{inspect(enrollment.last_error)} " <>
              "expected_sans=#{inspect(approved.required_csr_fields["san"])} " <>
              "actual_sans=#{inspect(csr_sans_for_debug(csr_pem))}"
          )
      end

    certificate =
      if Keyword.get(opts, :due_for_renewal, false) do
        make_certificate_due_for_renewal!(certificate, ca)
      else
        certificate
      end

    [{:Certificate, cert_der, :not_encrypted}] =
      :public_key.pem_decode(certificate.certificate_pem)

    %{
      certificate: certificate,
      cert_der: cert_der,
      enrollment: issued,
      pending_token: pending_token,
      tls_private_key: tls_private_key
    }
  end

  defp create_runtime_readable_secret!(agent_id, secret_path, secret_data) do
    {:ok, _secret} =
      Secrets.create_secret(%{
        "name" => "E2E Runtime Secret #{System.unique_integer([:positive])}",
        "secret_path" => secret_path,
        "secret_type" => "static",
        "secret_data" => secret_data,
        "created_by" => agent_id
      })

    {:ok, _policy} =
      Policies.create_policy(%{
        name: "e2e-runtime-read-#{System.unique_integer([:positive])}",
        description: "Allow E2E runtime channel secret read",
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => [secret_path],
          "allowed_operations" => ["read"]
        },
        entity_bindings: [agent_id]
      })

    :ok
  end

  defp generate_active_ca! do
    {:ok, ca} =
      CA.generate_root_ca(
        "Core Agent E2E Test Root CA #{System.unique_integer([:positive])}",
        "SecretHub Test",
        key_size: 2048
      )

    ca
  end

  defp make_certificate_due_for_renewal!(certificate, ca) do
    # An authentic, still-valid client leaf already past its renewal deadline.
    # Preserve the existing certificate's enrolled identity and key.
    previous = X509.Certificate.from_pem!(certificate.certificate_pem)
    now = DateTime.utc_now()
    validity = Validity.new(DateTime.add(now, -3, :day), DateTime.add(now, 10, :minute))

    extensions =
      for name <- [:basic_constraints, :key_usage, :ext_key_usage, :subject_alt_name] do
        {name, X509.Certificate.extension(previous, name)}
      end

    pem =
      X509.Certificate.new(
        X509.Certificate.public_key(previous),
        X509.Certificate.subject(previous),
        X509.Certificate.from_pem!(ca.certificate),
        X509.PrivateKey.from_pem!(ca.private_key),
        validity: validity,
        extensions: extensions
      )
      |> X509.Certificate.to_pem()

    assert {:ok, attrs} = Certificate.from_pem(pem)
    certificate |> Certificate.changeset(attrs) |> Repo.update!()
  end

  defp start_loopback_agent_endpoint!(tmp_dir) do
    assert {:ok, material} = Issuer.issue_server_certificate("localhost", ["localhost"])

    fixture = %{
      cert: private_fixture_file!(tmp_dir, "server.pem", material.certificate_pem),
      key: private_fixture_file!(tmp_dir, "server-key.pem", material.private_key_pem),
      ca: private_fixture_file!(tmp_dir, "ca.pem", material.ca_certificate_pem)
    }

    previous_config = Application.get_env(:secrethub_web, AgentEndpoint)
    previous_url = Application.get_env(:secrethub_web, :agent_trusted_endpoint)
    Application.put_env(:secrethub_web, AgentEndpoint, UnifiedAgentTLSFixture.config(fixture))

    on_exit(fn ->
      stop_registered_process(Connection)
      Supervisor.terminate_child(SecretHub.Web.Supervisor, AgentEndpoint)
      Supervisor.delete_child(SecretHub.Web.Supervisor, AgentEndpoint)
      restore_app_env(:secrethub_web, AgentEndpoint, previous_config)
      restore_app_env(:secrethub_web, :agent_trusted_endpoint, previous_url)
    end)

    assert :ok = AgentEndpointManager.ensure_started()
    assert {:ok, {{127, 0, 0, 1}, port}} = AgentEndpoint.server_info(:https)

    Application.put_env(
      :secrethub_web,
      :agent_trusted_endpoint,
      "wss://localhost:#{port}/agent/socket/websocket"
    )

    {fixture, port}
  end

  defp private_fixture_file!(tmp_dir, name, contents) do
    path = Path.join(tmp_dir, name)
    File.write!(path, "")
    File.chmod!(path, 0o600)
    File.write!(path, contents)
    path
  end

  defp await!(message, timeout, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout
    await_until!(message, deadline, fun)
  end

  defp await_until!(message, deadline, fun) do
    case fun.() do
      result when result not in [nil, false] ->
        result

      _not_yet ->
        if System.monotonic_time(:millisecond) >= deadline,
          do: flunk("Timed out awaiting #{message}")

        Process.sleep(50)
        await_until!(message, deadline, fun)
    end
  end

  defp openssh_public_key(public_key) do
    [{public_key, []}]
    |> :ssh_file.encode(:openssh_key)
    |> IO.iodata_to_binary()
    |> String.trim()
  end

  defp csr_pem_for_required_fields(private_key, required_fields) do
    required_fields
    |> csr_for_required_fields(private_key)
    |> X509.CSR.to_pem()
  end

  defp csr_for_required_fields(required_fields, private_key) do
    subject = required_fields["subject"]
    sans = required_fields["san"] || %{}

    uri_sans =
      sans
      |> Map.get("uri", [])
      |> List.wrap()
      |> Enum.map(&{:uniformResourceIdentifier, to_charlist(&1)})

    dns_sans =
      sans
      |> Map.get("dns", [])
      |> List.wrap()
      |> Enum.map(&{:dNSName, to_charlist(&1)})

    X509.CSR.new(private_key, [{"O", subject["O"]}, {"CN", subject["CN"]}],
      extension_request: [
        Extension.subject_alt_name(uri_sans ++ dns_sans),
        Extension.key_usage([:digitalSignature]),
        Extension.ext_key_usage([:clientAuth])
      ]
    )
  end

  defp csr_sans_for_debug(csr_pem) do
    {:ok, csr} = X509.CSR.from_pem(csr_pem)

    extension =
      csr
      |> X509.CSR.extension_request()
      |> Extension.find(:subject_alt_name)

    values = if extension, do: elem(extension, 3), else: []

    Enum.reduce(values, %{uri: [], dns: []}, fn
      {:uniformResourceIdentifier, value}, acc ->
        %{acc | uri: [to_string(value) | acc.uri]}

      {:dNSName, value}, acc ->
        %{acc | dns: [to_string(value) | acc.dns]}

      _other, acc ->
        acc
    end)
  end
end
