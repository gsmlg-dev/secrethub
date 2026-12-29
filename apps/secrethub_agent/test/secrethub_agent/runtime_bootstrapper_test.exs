defmodule SecretHub.Agent.RuntimeBootstrapperTest do
  use ExUnit.Case, async: false

  alias SecretHub.Agent.{Connection, HostKey, IdentityStore, RuntimeBootstrapper}

  @moduletag :tmp_dir

  setup do
    stop_registered_process(Connection)

    on_exit(fn ->
      stop_registered_process(Connection)
    end)

    :ok
  end

  test "plan_start returns ready material when trusted identity exists", %{tmp_dir: tmp_dir} do
    state_dir = Path.join(tmp_dir, "agent-state")
    material = valid_material()

    assert :ok = IdentityStore.write(state_dir, material)

    assert {:ok, :ready_for_runtime, %IdentityStore{} = loaded} =
             RuntimeBootstrapper.plan_start(state_dir)

    assert loaded.agent_id == material.agent_id
    assert loaded.private_key_pem == material.private_key_pem
  end

  test "plan_start keeps pending finalization when trusted identity still has a pending token", %{
    tmp_dir: tmp_dir
  } do
    state_dir = Path.join(tmp_dir, "agent-state")
    material = valid_material()

    pending = %{
      "enrollment_id" => "enrollment-1",
      "pending_token" => "pending-token",
      "enrollment_core_url" => "https://enrolled-core.example"
    }

    assert :ok = IdentityStore.write_enrollment(state_dir, pending, material)

    assert {:ok, :ready_for_runtime, %IdentityStore{}, ^pending} =
             RuntimeBootstrapper.plan_start(state_dir)
  end

  test "restart with trusted material and pending token uses the persisted enrollment URL", %{
    tmp_dir: tmp_dir
  } do
    state_dir = Path.join(tmp_dir, "agent-state")

    material =
      valid_material(%{
        "trusted_websocket_endpoint" => "wss://127.0.0.1:1",
        "expected_core_server_name" => "localhost",
        "connect_timeout_ms" => 10_000
      })

    pending = %{
      "enrollment_id" => "enrollment-1",
      "pending_token" => "pending-token",
      "enrollment_core_url" => "https://enrolled-core.example"
    }

    assert :ok = IdentityStore.write_enrollment(state_dir, pending, material)

    assert {:noreply, state} =
             RuntimeBootstrapper.handle_continue(:start_runtime, %RuntimeBootstrapper{
               core_url: "https://fallback-core.example",
               state_dir: state_dir
             })

    assert state.pending_finalization.core_url == "https://enrolled-core.example"
  end

  test "loss of the entire mount during runtime retry never starts a new enrollment", %{
    tmp_dir: dir
  } do
    state = %RuntimeBootstrapper{state_dir: dir}

    assert {:stop, :invalid_trusted_material, ^state} =
             RuntimeBootstrapper.handle_info(:start_runtime_retry, state)
  end

  test "plan_start returns needs enrollment when trusted identity is missing", %{tmp_dir: tmp_dir} do
    assert {:ok, :needs_enrollment} = RuntimeBootstrapper.plan_start(tmp_dir)
  end

  test "init defaults state directory to user-local agent state" do
    assert {:ok, %RuntimeBootstrapper{state_dir: state_dir}, {:continue, :start_runtime}} =
             RuntimeBootstrapper.init(core_url: "https://core.example")

    assert state_dir == Path.expand("~/.local/state/secrethub/agent")
  end

  test "converts websocket core URLs to enrollment HTTP URLs" do
    assert {:ok, "http://localhost:4664"} =
             RuntimeBootstrapper.enrollment_core_url("ws://localhost:4664")

    assert {:ok, "https://core.example:4664"} =
             RuntimeBootstrapper.enrollment_core_url("wss://core.example:4664/socket")

    assert {:ok, "https://core.example:4664"} =
             RuntimeBootstrapper.enrollment_core_url("https://core.example:4664")
  end

  test "rejects insecure enrollment URLs unless explicitly allowed" do
    original = Application.get_env(:secrethub_agent, :allow_insecure_enrollment)

    on_exit(fn ->
      restore_env(:allow_insecure_enrollment, original)
    end)

    Application.put_env(:secrethub_agent, :allow_insecure_enrollment, false)

    assert {:error, :insecure_enrollment_url} =
             RuntimeBootstrapper.enrollment_core_url("ws://core.example:4664")

    assert {:error, :insecure_enrollment_url} =
             RuntimeBootstrapper.enrollment_core_url("http://core.example:4664")

    Application.put_env(:secrethub_agent, :allow_insecure_enrollment, true)

    assert {:ok, "http://core.example:4664"} =
             RuntimeBootstrapper.enrollment_core_url("ws://core.example:4664")
  end

  test "builds trusted runtime options from loaded material" do
    private_key_pem = valid_material().private_key_pem

    connect_info = %{
      "trusted_websocket_endpoint" => "wss://core.example/agent/socket/websocket",
      "expected_core_server_name" => "core.example"
    }

    material = %IdentityStore{
      agent_id: "agent-1",
      certificate_pem: "agent-cert",
      private_key_pem: private_key_pem,
      ca_chain_pem: "ca-cert",
      connect_info: connect_info
    }

    callback = fn _payload -> :ok end

    assert [
             agent_id: "agent-1",
             connect_info: ^connect_info,
             certificate_pem: "agent-cert",
             private_key_pem: ^private_key_pem,
             ca_pem: "ca-cert",
             on_runtime_accepted: ^callback
           ] = RuntimeBootstrapper.trusted_connection_opts(material, callback)
  end

  test "accepted callback sends the runtime accepted payload to the owner" do
    callback = RuntimeBootstrapper.runtime_accepted_callback(self())
    payload = %{"agent_id" => "agent-1"}

    assert :ok = callback.(payload)
    assert_received {:runtime_accepted, ^payload}
  end

  test "accepted runtime message finalizes enrollment and deletes the pending token", %{
    tmp_dir: tmp_dir
  } do
    SecretHub.Agent.HTTPTest.verify_on_exit!()

    state_dir = Path.join(tmp_dir, "agent-state")
    pending = %{"enrollment_id" => "enrollment-1", "pending_token" => "pending-token"}
    assert :ok = File.mkdir_p(state_dir)
    assert :ok = File.write(Path.join(state_dir, "pending.json"), Jason.encode!(pending))

    SecretHub.Agent.HTTPTest.expect(__MODULE__, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/v1/agent/enrollments/enrollment-1/finalize"
      assert Plug.Conn.get_req_header(conn, "authorization") == ["Bearer pending-token"]
      assert conn.body_params == %{"status" => "trusted_connected"}

      SecretHub.Agent.HTTPTest.json(conn, %{"status" => "finalized"})
    end)

    Application.put_env(:secrethub_agent, :enrollment_http_options,
      transport: SecretHub.Agent.HTTPTest.transport(__MODULE__)
    )

    on_exit(fn ->
      Application.delete_env(:secrethub_agent, :enrollment_http_options)
    end)

    timer = Process.send_after(self(), :unused_runtime_accept_timeout, 10_000)

    state = %RuntimeBootstrapper{
      state_dir: state_dir,
      pending_finalization: %{
        core_url: "https://core.example:4664",
        pending: pending,
        timer: timer
      }
    }

    assert {:noreply, next_state} =
             RuntimeBootstrapper.handle_info(
               {:runtime_accepted, %{"agent_id" => "agent-1"}},
               state
             )

    assert next_state.pending_finalization == nil
    refute File.exists?(Path.join(state_dir, "pending.json"))
  end

  test "accepted runtime finalization failure keeps pending state and retry can finalize", %{
    tmp_dir: tmp_dir
  } do
    SecretHub.Agent.HTTPTest.verify_on_exit!()

    state_dir = Path.join(tmp_dir, "agent-state")
    pending = %{"enrollment_id" => "enrollment-1", "pending_token" => "pending-token"}
    assert :ok = File.mkdir_p(state_dir)
    assert :ok = File.write(Path.join(state_dir, "pending.json"), Jason.encode!(pending))

    {:ok, counter} = Agent.start_link(fn -> 0 end)

    SecretHub.Agent.HTTPTest.expect(__MODULE__, 2, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/v1/agent/enrollments/enrollment-1/finalize"
      assert conn.body_params == %{"status" => "trusted_connected"}

      Agent.get_and_update(counter, fn count -> {count, count + 1} end)
      |> case do
        0 ->
          conn
          |> Plug.Conn.put_status(503)
          |> SecretHub.Agent.HTTPTest.json(%{"error" => "temporarily unavailable"})

        1 ->
          SecretHub.Agent.HTTPTest.json(conn, %{"status" => "finalized"})
      end
    end)

    Application.put_env(:secrethub_agent, :enrollment_http_options,
      transport: SecretHub.Agent.HTTPTest.transport(__MODULE__)
    )

    on_exit(fn ->
      Application.delete_env(:secrethub_agent, :enrollment_http_options)
    end)

    timer = Process.send_after(self(), :unused_runtime_accept_timeout, 10_000)

    state = %RuntimeBootstrapper{
      state_dir: state_dir,
      pending_finalization: %{
        core_url: "https://core.example:4664",
        pending: pending,
        timer: timer,
        phase: :waiting_for_runtime,
        retry_count: 1_100
      }
    }

    assert {:noreply, retry_state} =
             RuntimeBootstrapper.handle_info(
               {:runtime_accepted, %{"agent_id" => "agent-1"}},
               state
             )

    assert retry_state.pending_finalization.phase == :finalize_success_retry
    assert retry_state.pending_finalization.retry_count == 1_101
    assert Process.read_timer(retry_state.pending_finalization.timer) in 55_000..60_000
    assert File.exists?(Path.join(state_dir, "pending.json"))

    assert {:noreply, finalized_state} =
             RuntimeBootstrapper.handle_info(:runtime_finalize_success_retry, retry_state)

    assert finalized_state.pending_finalization == nil
    refute File.exists?(Path.join(state_dir, "pending.json"))
  end

  test "a malformed private key blocks restart without deleting pending state", %{tmp_dir: dir} do
    pending = %{"enrollment_id" => "enrollment-1", "pending_token" => "pending-token"}
    material = %{valid_material() | private_key_pem: "not a private key"}
    assert :ok = IdentityStore.write_enrollment(dir, pending, material)
    state = %RuntimeBootstrapper{state_dir: dir}

    assert {:stop, :invalid_trusted_material, ^state} =
             RuntimeBootstrapper.handle_continue(:start_runtime, state)

    assert File.read!(Path.join(dir, "agent-key.pem")) == material.private_key_pem
    assert Jason.decode!(File.read!(Path.join(dir, "pending.json"))) == pending
  end

  test "partial state appearing during an outage blocks automatic retries and writes", %{
    tmp_dir: dir
  } do
    path = Path.join(dir, "agent-key.pem")
    File.write!(path, "surviving key")
    state = %RuntimeBootstrapper{state_dir: dir}

    assert {:stop, :invalid_trusted_material, ^state} =
             RuntimeBootstrapper.handle_info(:enrollment_retry, state)

    assert {:error, :invalid_trusted_material} =
             SecretHub.Agent.Enrollment.enroll(storage_dir: dir, core_url: "https://core.example")

    assert {:error, :invalid_trusted_material} =
             IdentityStore.write_enrollment(dir, %{}, valid_material())

    assert File.ls!(dir) == ["agent-key.pem"]
    assert File.read!(path) == "surviving key"
  end

  test "startup rejects mismatched keys, CA, identity metadata and endpoints", %{tmp_dir: dir} do
    original = valid_material()
    unrelated = valid_material()

    for material <- [
          %{original | private_key_pem: unrelated.private_key_pem},
          %{original | ca_chain_pem: unrelated.ca_chain_pem},
          put_in(original, [:identity, "agent_id"], "another-agent"),
          put_in(original, [:identity, "certificate_fingerprint"], "stale"),
          put_in(original, [:identity, "certificate_serial"], "invalid"),
          %{original | connect_info: %{}},
          put_in(
            original,
            [:connect_info, "trusted_websocket_endpoint"],
            "ws://untrusted.example"
          ),
          put_in(original, [:connect_info, "expected_core_server_name"], [])
        ] do
      corrupt_dir = Path.join(dir, Integer.to_string(System.unique_integer([:positive])))
      assert :ok = IdentityStore.write(corrupt_dir, material)
      assert {:error, :invalid_trusted_material} = RuntimeBootstrapper.plan_start(corrupt_dir)

      assert {:error, :identity_already_exists} =
               IdentityStore.write_enrollment(corrupt_dir, %{}, original)
    end
  end

  test "pending finalization is private, well formed and bound to the persisted enrollment", %{
    tmp_dir: dir
  } do
    pending = %{"enrollment_id" => "enrollment-1", "pending_token" => "private-token"}
    assert :ok = IdentityStore.write_enrollment(dir, pending, valid_material())
    path = Path.join(dir, "pending.json")
    File.chmod!(path, 0o644)
    assert {:error, :invalid_pending_token} = RuntimeBootstrapper.plan_start(dir)
    File.chmod!(path, 0o600)

    for body <- [
          "private-token",
          Jason.encode!([]),
          Jason.encode!(Map.put(pending, "enrollment_id", "other")),
          Jason.encode!(Map.put(pending, "pending_token", nil)),
          Jason.encode!(Map.put(pending, "enrollment_core_url", []))
        ] do
      File.write!(path, body)
      assert {:error, :invalid_pending_token} = RuntimeBootstrapper.plan_start(dir)
      assert File.read!(path) == body
    end
  end

  test "runtime accept timeout keeps trusted material and reschedules", %{tmp_dir: tmp_dir} do
    SecretHub.Agent.HTTPTest.verify_on_exit!()

    state_dir = Path.join(tmp_dir, "agent-state")
    pending = %{"enrollment_id" => "enrollment-1", "pending_token" => "pending-token"}
    timer = Process.send_after(self(), :unused_runtime_accept_timeout, 10_000)
    assert :ok = IdentityStore.write(state_dir, valid_material())
    assert :ok = File.write(Path.join(state_dir, "pending.json"), Jason.encode!(pending))

    # No finalize-failure HTTP call may happen; any request fails the test.
    Application.put_env(:secrethub_agent, :enrollment_http_options,
      transport: SecretHub.Agent.HTTPTest.transport(__MODULE__)
    )

    on_exit(fn ->
      Application.delete_env(:secrethub_agent, :enrollment_http_options)
    end)

    state = %RuntimeBootstrapper{
      state_dir: state_dir,
      pending_finalization: %{
        core_url: "https://core.example:4664",
        pending: pending,
        timer: timer,
        timeout_ms: 10_000,
        phase: :waiting_for_runtime,
        retry_count: 0
      }
    }

    assert {:noreply, next_state} =
             RuntimeBootstrapper.handle_info(:runtime_accept_timeout, state)

    assert next_state.pending_finalization.phase == :waiting_for_runtime
    assert next_state.pending_finalization.retry_count == 1
    assert is_reference(next_state.pending_finalization.timer)
    Process.cancel_timer(next_state.pending_finalization.timer)

    assert File.exists?(Path.join(state_dir, "pending.json"))
    assert File.exists?(Path.join(state_dir, "agent-cert.pem"))
    assert File.exists?(Path.join(state_dir, "agent-key.pem"))
    assert File.exists?(Path.join(state_dir, "ca-chain.pem"))
    assert File.exists?(Path.join(state_dir, "connect-info.json"))
    assert File.exists?(Path.join(state_dir, "identity.json"))
  end

  test "enrollment failure schedules a retry instead of stopping", %{tmp_dir: tmp_dir} do
    SecretHub.Agent.HTTPTest.verify_on_exit!()

    state_dir = Path.join(tmp_dir, "agent-state")

    SecretHub.Agent.HTTPTest.expect(__MODULE__, fn conn ->
      assert conn.method == "POST"
      assert conn.request_path == "/v1/agent/enrollments"

      conn
      |> Plug.Conn.put_status(503)
      |> SecretHub.Agent.HTTPTest.json(%{"error" => "temporarily unavailable"})
    end)

    Application.put_env(:secrethub_agent, :enrollment_http_options,
      transport: SecretHub.Agent.HTTPTest.transport(__MODULE__)
    )

    on_exit(fn ->
      Application.delete_env(:secrethub_agent, :enrollment_http_options)
    end)

    state = %RuntimeBootstrapper{
      core_url: "https://core.example:4664",
      state_dir: state_dir,
      enrollment_opts: [host_key: test_host_key(tmp_dir)]
    }

    assert {:noreply, retry_state} =
             RuntimeBootstrapper.handle_continue(:start_runtime, state)

    assert retry_state.enrollment_retry_count == 1
    assert retry_state.runtime_pid == nil

    # The retry message is delivered to the calling process.
    assert_receive :enrollment_retry, 2_000
  end

  test "rejected enrollment stops instead of retrying", %{tmp_dir: tmp_dir} do
    SecretHub.Agent.HTTPTest.verify_on_exit!()

    state_dir = Path.join(tmp_dir, "agent-state")

    {:ok, counter} = Agent.start_link(fn -> 0 end)

    SecretHub.Agent.HTTPTest.expect(__MODULE__, 2, fn conn ->
      case Agent.get_and_update(counter, fn count -> {count, count + 1} end) do
        0 ->
          assert conn.request_path == "/v1/agent/enrollments"

          SecretHub.Agent.HTTPTest.json(conn, %{
            "enrollment_id" => "enrollment-1",
            "pending_token" => "pending-token",
            "status" => "pending"
          })

        1 ->
          assert conn.request_path == "/v1/agent/enrollments/enrollment-1/status"
          SecretHub.Agent.HTTPTest.json(conn, %{"status" => "rejected"})
      end
    end)

    Application.put_env(:secrethub_agent, :enrollment_http_options,
      transport: SecretHub.Agent.HTTPTest.transport(__MODULE__)
    )

    on_exit(fn ->
      Application.delete_env(:secrethub_agent, :enrollment_http_options)
    end)

    state = %RuntimeBootstrapper{
      core_url: "https://core.example:4664",
      state_dir: state_dir,
      enrollment_opts: [host_key: test_host_key(tmp_dir)]
    }

    assert {:stop, {:enrollment_rejected, _payload}, _state} =
             RuntimeBootstrapper.handle_continue(:start_runtime, state)
  end

  defp valid_material(
         connect_info \\ %{
           "trusted_websocket_endpoint" => "wss://core.example/agent/socket/websocket"
         }
       ) do
    SecretHub.Agent.TestIdentity.material("agent-1", connect_info)
  end

  defp test_host_key(tmp_dir) do
    path = Path.join(tmp_dir, "ssh_host_rsa_key")

    {_, 0} = System.cmd("ssh-keygen", ["-q", "-t", "rsa", "-N", "", "-f", path])

    {:ok, host_key} = HostKey.discover(paths: [rsa: path])
    host_key
  end

  defp stop_registered_process(name) do
    case Process.whereis(name) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 1000)
    end
  catch
    :exit, _reason -> :ok
  end

  defp restore_env(key, nil), do: Application.delete_env(:secrethub_agent, key)
  defp restore_env(key, value), do: Application.put_env(:secrethub_agent, key, value)
end
