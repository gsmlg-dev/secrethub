Code.require_file("../support/caddy_http_auth.exs", __DIR__)

defmodule SecretHub.Agent.HostCredentialsTest do
  use ExUnit.Case, async: false

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.{Cache, CertVerifier, UDSServer}
  alias SecretHub.Agent.CaddyHTTPAuthTest
  alias SecretHub.Agent.CredentialCoreFixture
  alias SecretHub.Agent.HostCredentials.{HTTPAuth, Provider, Readiness}

  @moduletag :tmp_dir
  @entry "11111111-2222-4333-8444-555555555555"

  setup_all do
    {:ok, verifier} = HTTPAuth.hash_password("caddy-test-password")
    {:ok, next_verifier} = HTTPAuth.hash_password("rotated-test-password")
    %{http_verifier: verifier, next_http_verifier: next_verifier}
  end

  setup %{tmp_dir: dir} do
    {:ok, _} = Application.ensure_all_started(:telemetry)
    start_supervised!({Journal, state_dir: dir})
    start_supervised!(CertVerifier)
    start_supervised!(Cache)

    start_supervised!(
      {Task.Supervisor, name: SecretHub.Agent.HostCredentials.Tasks, max_children: 64}
    )

    start_supervised!({CredentialCoreFixture, owner: self()})
    path = Path.join(System.tmp_dir!(), "sh-hc-#{System.unique_integer([:positive])}.sock")
    on_exit(fn -> File.rm(path) end)
    start_supervised!({UDSServer, socket_path: path, request_timeout: 5_000})
    :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
    %{path: path}
  end

  test "timings are off by default, opt in at start, and expose only bounded local counters",
       %{path: path} do
    socket = connect(path)

    assert %{"error" => %{"code" => "PROOF_REQUIRED"}} =
             request(socket, "credential_timings", %{})

    assert {:ok, prior} = Journal.batch()
    stop_supervised!(UDSServer)

    variable = "SECRET_HUB_AGENT_CREDENTIAL_TIMINGS"
    original = System.get_env(variable)
    System.put_env(variable, "1")

    try do
      start_supervised!({UDSServer, socket_path: path})
    after
      if original, do: System.put_env(variable, original), else: System.delete_env(variable)
    end

    :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
    local = connect(path)
    assert %{"data" => initial} = request(local, "credential_timings", %{})
    assert map_size(initial) == 12
    assert Enum.all?(initial, fn {_, value} -> value == 0 end)
    reply_with(fn "get", _ -> {:ok, get_response("private-value", 1, 1)} end)
    assert %{"status" => "ok"} = request(local, "credential_get", generic())
    reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
    assert %{"error" => %{"code" => "FORBIDDEN"}} = request(local, "credential_get", generic())
    await_phases(length(prior) + 7)
    snapshot = await_completed(local, 2, 100)
    assert map_size(snapshot) == 12

    for stage <- ~w(handler queue upstream journal send finish) do
      assert snapshot[stage <> "_count"] == if(stage == "journal", do: 5, else: 2)
      duration = snapshot[stage <> "_us"]
      assert is_integer(duration) and duration >= 0
    end

    assert %{"status" => "error"} = request(local, "credential_timings", %{"reset" => true})
    assert %{"data" => ^snapshot} = request(local, "credential_timings", %{})
    app = connect(path)
    request(app, "authenticate", %{"auth_version" => 2, "certificate" => "invalid"})
    assert %{"error" => %{"code" => "PROOF_REQUIRED"}} = request(app, "credential_timings", %{})
  end

  test "a full UDS request window rejects the ninth read and resumes after draining",
       %{path: path} do
    socket = connect(path)
    owner = self()

    reply_with(fn "get", _ ->
      send(owner, {:pending_read, self()})

      receive do
        :release -> {:ok, get_response("released", 1, 1)}
      end
    end)

    for i <- 1..8, do: send_frame(socket, "read-#{i}", "credential_get", generic())

    workers =
      for _ <- 1..8 do
        assert_receive {:pending_read, pid}, 2_000
        pid
      end

    assert %{"request_id" => "overflow", "error" => %{"code" => "BUSY"}} =
             request(socket, "credential_get", generic(), "overflow")

    refute_receive {:pending_read, _}
    Enum.each(workers, &send(&1, :release))
    replies = for _ <- 1..8, do: recv(socket)
    assert Enum.sort(Enum.map(replies, & &1["request_id"])) == Enum.map(1..8, &"read-#{&1}")
    assert Enum.all?(replies, &(&1["data"]["value"] == "released"))
    await_phases(34)
    assert {:ok, events} = Journal.batch()
    assert Enum.count(events, &(&1["phase"] == "rejected")) == 1
    reply_with(fn "get", _ -> {:ok, get_response("again", 2, 2)} end)
    assert %{"data" => %{"value" => "again"}} = request(socket, "credential_get", generic())
  end

  test "credential operations are forwarded with audit correlation and Agent-only identity",
       %{path: path} do
    socket = connect(path)

    reply_with(fn "get", payload ->
      assert payload["namespace"] == "generic" and payload["account"] == "u"
      assert is_binary(payload["audit_request_id"]) and is_binary(payload["audit_attempt_id"])
      refute Map.has_key?(payload, "agent_id")
      {:ok, get_response("v-1", 1, 1)}
    end)

    assert %{"status" => "ok", "data" => %{"value" => "v-1", "username" => "u"}} =
             request(socket, "credential_get", generic())

    await_phases(4)
    assert {:ok, events} = Journal.batch()

    assert Enum.all?(events, fn event ->
             event["schema_version"] == 2 and event["operation"] == "credential_read" and
               event["application_id"] == nil and event["identity_status"] == "unverified"
           end)

    refute Jason.encode!(events) =~ "v-1"
  end

  test "cached values are released only after Core confirms the exact revisions",
       %{path: path} do
    socket = connect(path)
    reply_with(fn "get", _ -> {:ok, get_response("v-1", 1, 4)} end)
    assert %{"data" => %{"value" => "v-1"}} = request(socket, "credential_get", generic())

    reply_with(fn "get", payload ->
      assert payload["known"] == %{
               "entry_id" => @entry,
               "binding_revision" => 1,
               "source_revision" => 4
             }

      {:ok,
       Map.merge(Map.drop(get_response("x", 1, 4), ["value", "username"]), %{
         "not_modified" => true
       })}
    end)

    assert %{"data" => %{"value" => "v-1"}} = request(socket, "credential_get", generic())

    # A later denial never releases the cached plaintext and drops the entry.
    reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
    assert %{"error" => %{"code" => "FORBIDDEN"}} = request(socket, "credential_get", generic())

    reply_with(fn "get", payload ->
      assert payload["known"] == nil
      {:ok, %{"not_modified" => true, "entry_id" => @entry}}
    end)

    assert %{"error" => %{"code" => "UNAVAILABLE"}} = request(socket, "credential_get", generic())
  end

  test "a cached value is never released while the audit journal is unavailable",
       %{path: path} do
    socket = connect(path)
    reply_with(fn "get", _ -> {:ok, get_response("v-1", 1, 4)} end)
    assert %{"data" => %{"value" => "v-1"}} = request(socket, "credential_get", generic())

    stop_supervised!(Journal)
    reply_with(fn _, _ -> flunk("Core must not be called without audit admission") end)

    response = request(socket, "credential_get", generic())
    assert %{"error" => %{"code" => "AUDIT_UNAVAILABLE"}} = response
    refute Jason.encode!(response) =~ "v-1"
  end

  test "a slow Core call does not stall other clients and replies keep their request ids",
       %{path: path} do
    slow = connect(path)
    fast = connect(path)

    reply_with(fn
      "get", %{"account" => "slow"} ->
        Process.sleep(1_500)
        {:ok, get_response("slow-value", 1, 1)}

      "get", _ ->
        {:ok, get_response("fast-value", 1, 1)}
    end)

    send_frame(slow, "slow-1", "credential_get", Map.put(generic(), "account", "slow"))
    started = System.monotonic_time(:millisecond)

    assert %{"request_id" => "fast-1", "data" => %{"value" => "fast-value"}} =
             request(fast, "credential_get", generic(), "fast-1")

    assert System.monotonic_time(:millisecond) - started < 1_000
    assert %{"request_id" => "slow-1", "data" => %{"value" => "slow-value"}} = recv(slow)
  end

  test "rollback to a v1-only Core retains v2 evidence and obeys journal delivery gates",
       %{path: path, tmp_dir: dir} do
    socket = connect(path)
    reply_with(fn "get", _ -> {:ok, get_response("v-1", 1, 1)} end)
    assert %{"data" => %{"value" => "v-1"}} = request(socket, "credential_get", generic())
    await_phases(4)
    {:ok, events} = Journal.batch()
    ids = Enum.map(events, & &1["event_id"])

    # An older Core rejects schema v2; the Reporter quarantines rather than discards.
    assert :ok = Journal.quarantine(ids, "unsupported_schema")
    assert {:ok, []} = Journal.batch()

    # Evidence survives restart; a full quarantine stops new deliveries.
    stop_supervised!(Journal)
    start_supervised!({Journal, state_dir: dir, max_quarantine: length(ids)})
    assert {:ok, quarantined} = Journal.quarantined()
    assert Enum.sort(Enum.map(quarantined, & &1["event_id"])) == Enum.sort(ids)

    reply_with(fn _, _ -> flunk("Core must not be called while audit admission is closed") end)

    assert %{"error" => %{"code" => "AUDIT_UNAVAILABLE"}} =
             request(socket, "credential_get", generic())

    # After restoring a v2-capable Core, explicit replay restores the originals.
    assert :ok = Journal.replay_quarantined(ids)
    assert {:ok, replayed} = Journal.batch()
    assert Enum.sort_by(replayed, & &1["event_id"]) == Enum.sort_by(events, & &1["event_id"])
    assert Enum.all?(replayed, &(&1["schema_version"] == 2))

    reply_with(fn "get", _ -> {:ok, get_response("v-2", 1, 2)} end)
    assert %{"data" => %{"value" => "v-2"}} = request(socket, "credential_get", generic())
  end

  test "write timeouts are reported as unconfirmed, not as failures", %{path: path} do
    socket = connect(path)
    reply_with(fn "put", _ -> {:error, :timeout} end)
    put = Map.put(generic(), "value", "new")
    assert %{"error" => %{"code" => "UNCONFIRMED"}} = request(socket, "credential_put", put)
  end

  test "invalid requests, missing capability and application connections are refused",
       %{path: path} do
    socket = connect(path)
    reply_with(fn _, _ -> flunk("Core must not be called") end)

    assert %{"error" => %{"code" => "INVALID_REQUEST"}} =
             request(socket, "credential_get", Map.put(generic(), "agent_id", "spoofed"))

    :ok = UDSServer.configure_runtime("agent-1", 2, [])
    other = connect(path)

    assert %{"error" => %{"code" => "INCOMPATIBLE_VERSION"}} =
             request(other, "credential_get", generic())

    :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
    app = connect(path)
    request(app, "authenticate", %{"auth_version" => 2, "certificate" => "invalid"})

    assert %{"error" => %{"code" => "AGENT_SCOPE_REQUIRED"}} =
             request(app, "credential_get", generic())
  end

  test "list pages are trimmed to the frame limit without skipping entries", %{path: path} do
    socket = connect(path)

    entries =
      for i <- 1..60 do
        %{
          "entry_id" =>
            "00000000-0000-4000-8000-#{String.pad_leading(Integer.to_string(i), 12, "0")}",
          "namespace" => "generic",
          "service" => String.duplicate("s", 250),
          "context" => "",
          "authority" => "",
          "account" => String.duplicate("a", 500),
          "username" => String.duplicate("a", 500)
        }
      end

    reply_with(fn "list", _ -> {:ok, %{"entries" => entries, "next_cursor" => nil}} end)
    response = request(socket, "credential_list", %{"namespace" => "generic"})
    returned = response["data"]["entries"]
    assert length(returned) < 60
    assert response["data"]["next_cursor"] == List.last(returned)["entry_id"]
    assert returned == Enum.take(entries, length(returned))
  end

  describe "systemd provider" do
    test "seventeen providers leave request capacity available", %{tmp_dir: dir, path: path} do
      config = provider_config(dir, 17)
      start_supervised!({Provider, config: config})
      assert Provider.ready?()
      assert Task.Supervisor.children(SecretHub.Agent.HostCredentials.Tasks) == []

      reply_with(fn "get", _ -> {:ok, get_response("provider-value", 1, 1)} end)

      for endpoint <- config.endpoints do
        assert read_all(Path.join(config.socket_dir, endpoint.name <> ".sock")) ==
                 "provider-value"
      end

      assert %{"data" => %{"value" => "provider-value"}} =
               request(connect(path), "credential_get", generic())
    end

    test "request saturation leaves listeners alive and recovers after capacity returns",
         %{tmp_dir: dir} do
      config = provider_config(dir, 17)
      start_supervised!({Provider, config: config})
      tasks = SecretHub.Agent.HostCredentials.Tasks

      blockers =
        for _ <- 1..64 do
          {:ok, pid} =
            Task.Supervisor.start_child(tasks, fn ->
              receive do
                :release -> :ok
              end
            end)

          {pid, Process.monitor(pid)}
        end

      reply_with(fn "get", _ -> {:ok, get_response("available-again", 1, 1)} end)
      socket_path = Path.join(config.socket_dir, "credential-1.sock")
      assert read_all(socket_path) == ""
      assert Provider.ready?()

      Enum.each(blockers, fn {pid, ref} ->
        send(pid, :release)
        assert_receive {:DOWN, ^ref, :process, ^pid, :normal}
      end)

      assert read_all(socket_path) == "available-again"
    end

    test "provider shutdown closes active connections and reaps its acceptors", %{tmp_dir: dir} do
      owner = self()
      config = provider_config(dir, 1)

      resolver = fn _socket, _entry, _field, _context ->
        send(owner, {:accepted, self()})

        receive do
          :continue -> :ok
        end
      end

      start_supervised!({Provider, config: config, resolver: resolver})
      socket_path = Path.join(config.socket_dir, "credential-1.sock")
      socket = connect(socket_path)
      assert_receive {:accepted, worker}
      monitor = Process.monitor(worker)

      stop_supervised!(Provider)
      assert_receive {:DOWN, ^monitor, :process, ^worker, :shutdown}
      assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1_000)
      refute File.exists?(socket_path)

      start_supervised!({Provider, config: config})
      reply_with(fn "get", _ -> {:ok, get_response("after-restart", 1, 1)} end)
      assert read_all(socket_path) == "after-restart"
    end

    test "readiness requires negotiation, a live Core connection and provider startup",
         %{tmp_dir: dir, path: path} do
      socket = connect(path)
      reply_with(fn _, _ -> flunk("readiness must not fetch credentials") end)
      assert %{"data" => %{"ready" => false}} = request(socket, "credential_ready", %{})

      start_supervised!({Provider, config: provider_config(dir, 1)})
      CredentialCoreFixture.set_ready(false)
      assert %{"data" => %{"ready" => false}} = request(socket, "credential_ready", %{})

      CredentialCoreFixture.set_ready(true)
      :ok = UDSServer.configure_runtime("agent-1", 2, [])
      assert %{"data" => %{"ready" => false}} = request(socket, "credential_ready", %{})

      :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
      assert %{"data" => %{"ready" => true}} = request(socket, "credential_ready", %{})

      CredentialCoreFixture.set_ready(false)
      assert %{"data" => %{"ready" => false}} = request(socket, "credential_ready", %{})
      assert {:ok, []} = Journal.batch()
    end

    @tag capture_log: true
    test "a provider crash reaps old connections and restarts its listeners",
         %{tmp_dir: dir, path: path} do
      owner = self()

      resolver = fn _socket, _entry, _field, _context ->
        send(owner, {:accepted, self()})

        receive do
          :continue -> :ok
        end
      end

      config = provider_config(dir, 1)
      provider = start_supervised!({Provider, config: config, resolver: resolver})
      socket = connect(Path.join(config.socket_dir, "credential-1.sock"))
      assert_receive {:accepted, worker}, 1_000
      monitor = Process.monitor(worker)

      Process.exit(provider, :kill)
      assert_receive {:DOWN, ^monitor, :process, ^worker, _}, 1_000
      assert {:error, :closed} = :gen_tcp.recv(socket, 0, 1_000)
      assert Readiness.wait(path, 2_000) == :ok
      assert Process.whereis(Provider) != provider
    end

    test "writes raw bytes to an allowed peer and nothing on denial", %{tmp_dir: dir} do
      uid = current_uid()

      config = %{
        socket_dir: short_dir(dir),
        allowed_uids: [uid],
        endpoints: [%{name: "db", entry_id: @entry, field: "value", units: []}]
      }

      start_supervised!({Provider, config: config})
      socket_path = Path.join(config.socket_dir, "db.sock")

      reply_with(fn "get", %{"entry_id" => @entry} -> {:ok, get_response("raw\nbytes", 1, 1)} end)
      assert read_all(socket_path) == "raw\nbytes"

      reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
      assert read_all(socket_path) == ""

      reply_with(fn "get", _ -> {:ok, get_response("", 1, 1)} end)
      assert read_all(socket_path) == ""
    end

    test "refuses peers outside the allowed UIDs without calling Core", %{tmp_dir: dir} do
      config = %{
        socket_dir: short_dir(dir),
        allowed_uids: [current_uid() + 1],
        endpoints: [%{name: "db", entry_id: @entry, field: "value", units: []}]
      }

      start_supervised!({Provider, config: config})
      reply_with(fn _, _ -> flunk("Core must not be called") end)
      assert read_all(Path.join(config.socket_dir, "db.sock")) == ""
    end

    test "configuration accepts only identifiers and bounded names" do
      good =
        Jason.encode!(%{
          "socket_dir" => "/run/secrethub-credentials",
          "providers" => %{"db-password" => %{"entry_id" => @entry, "field" => "value"}}
        })

      assert {:ok, %{allowed_uids: [0], endpoints: [%{name: "db-password"}]}} =
               Provider.parse_config(good)

      for providers <- [
            %{"../x" => %{"entry_id" => @entry, "field" => "value"}},
            %{"db" => %{"entry_id" => "prod.db.password", "field" => "value"}},
            %{"db" => %{"entry_id" => @entry, "field" => "password", "value" => "plain"}}
          ] do
        json = Jason.encode!(%{"socket_dir" => "/run/x", "providers" => providers})
        assert {:error, _} = Provider.parse_config(json)
      end
    end
  end

  describe "HTTP authentication provider" do
    setup %{tmp_dir: dir} do
      socket_dir = Path.join(short_dir(dir), "secrethub-credentials")
      File.mkdir_p!(socket_dir)
      File.chmod!(socket_dir, 0o700)

      config = %{
        socket_dir: socket_dir,
        allowed_uids: [current_uid()],
        endpoints: [
          %{name: "basic", entry_id: @entry, field: "http_basic", units: []},
          %{name: "proxy", entry_id: @entry, field: "http_proxy", units: []}
        ]
      }

      start_supervised!({Provider, config: config})

      %{
        basic_socket: Path.join(config.socket_dir, "basic.sock"),
        proxy_socket: Path.join(config.socket_dir, "proxy.sock")
      }
    end

    @tag :caddy_http_auth
    @tag skip:
           if(is_nil(System.get_env("SECRETHUB_TEST_AUTH_CADDY")),
             do: "requires a Caddy build with the SecretHub HTTP authentication plugin",
             else: false
           )
    test "real Caddy challenges, authorizes and honors fresh Core decisions", context do
      binary = System.fetch_env!("SECRETHUB_TEST_AUTH_CADDY")

      for {mode, path, challenge} <- [
            {"basic", context.basic_socket, 401},
            {"proxy", context.proxy_socket, 407}
          ] do
        value = http_document(context.http_verifier, mode)
        reply_with(fn "get", _ -> {:ok, get_response(value, 1, 1)} end)

        CaddyHTTPAuthTest.run(binary, mode, path, fn request ->
          assert request.(nil) == challenge
          assert request.("wrong") == challenge
          assert request.("caddy-test-password") == 204
          rotated = http_document(context.next_http_verifier, mode)
          reply_with(fn "get", _ -> {:ok, get_response(rotated, 1, 2)} end)
          assert request.("caddy-test-password") == challenge
          assert request.("rotated-test-password") == 204
          reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
          assert request.("rotated-test-password") == 503
        end)
      end
    end

    test "returns a decision and EOF while preserving separate Core and authentication audits",
         %{basic_socket: path, http_verifier: verifier} do
      value = http_document(verifier)

      reply_with(fn "get", payload ->
        assert payload["entry_id"] == @entry

        assert Map.keys(payload) |> Enum.sort() ==
                 Enum.sort(~w(entry_id known audit_request_id audit_attempt_id))

        {:ok, get_response(value, 1, 1)}
      end)

      assert http_request(path) == "allow\n"
      assert {:ok, stat} = File.stat(path)
      assert Bitwise.band(stat.mode, 0o777) == 0o600
      await_phases(8)
      {:ok, events} = Journal.batch()

      assert Enum.count(events, &(&1["operation"] == "authenticate")) == 4
      assert Enum.count(events, &(&1["operation"] == "credential_read")) == 4

      assert Enum.any?(
               events,
               &(&1["operation"] == "authenticate" and &1["outcome"] == "success")
             )

      refute Jason.encode!(events) =~ "caddy-test-password"
      refute Jason.encode!(events) =~ verifier
      refute Jason.encode!(events) =~ "users"
    end

    test "rejects wrong passwords and unknown usernames with no verifier response",
         %{basic_socket: path, http_verifier: verifier} do
      reply_with(fn "get", _ -> {:ok, get_response(http_document(verifier), 1, 1)} end)
      assert http_request(path, %{"password" => "wrong-test-password"}) == "deny\n"
      assert http_request(path, %{"username" => "unknown-test-user"}) == "deny\n"
      await_phases(16)
      {:ok, events} = Journal.batch()

      assert Enum.count(events, fn event ->
               event["operation"] == "authenticate" and event["phase"] == "response_sent" and
                 event["outcome"] == "denied" and event["reason_code"] == "unauthorized"
             end) == 2

      refute Jason.encode!(events) =~ "unknown-test-user"
      refute Jason.encode!(events) =~ "wrong-test-password"
    end

    test "separates basic and proxy modes and never forwards client claims to Core",
         %{basic_socket: basic, proxy_socket: proxy, http_verifier: verifier} do
      reply_with(fn "get", _ -> {:ok, get_response(http_document(verifier, "proxy"), 1, 1)} end)
      assert http_request(proxy, %{"mode" => "proxy"}) == "allow\n"

      reply_with(fn _, _ -> flunk("a mismatched mode must not reach Core") end)
      assert http_request(basic, %{"mode" => "proxy"}) == "deny\n"
      assert http_request(proxy) == "deny\n"
      assert http_request(basic, %{"entry_id" => Ecto.UUID.generate()}) == "deny\n"
    end

    test "reauthorizes every cached verifier and applies rotation and binding denial",
         %{basic_socket: path, http_verifier: verifier, next_http_verifier: next_verifier} do
      value = http_document(verifier)
      reply_with(fn "get", _ -> {:ok, get_response(value, 1, 4)} end)
      assert http_request(path) == "allow\n"

      reply_with(fn "get", payload ->
        assert payload["known"] == %{
                 "entry_id" => @entry,
                 "binding_revision" => 1,
                 "source_revision" => 4
               }

        {:ok,
         Map.merge(Map.drop(get_response("", 1, 4), ["value", "username"]), %{
           "not_modified" => true
         })}
      end)

      assert http_request(path) == "allow\n"
      reply_with(fn "get", _ -> {:ok, get_response(http_document(next_verifier), 1, 5)} end)
      assert http_request(path) == "deny\n"
      assert http_request(path, %{"password" => "rotated-test-password"}) == "allow\n"

      reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
      assert http_request(path, %{"password" => "rotated-test-password"}) == "unavailable\n"

      reply_with(fn "get", payload ->
        assert payload["known"] == nil
        {:ok, %{"not_modified" => true, "entry_id" => @entry}}
      end)

      assert http_request(path, %{"password" => "rotated-test-password"}) == "unavailable\n"
    end

    test "fails closed for missing Core, runtime capability and audit admission",
         %{basic_socket: path, http_verifier: verifier} do
      reply_with(fn "get", _ -> {:ok, get_response(http_document(verifier), 1, 1)} end)
      assert http_request(path) == "allow\n"

      reply_with(fn "get", _ -> {:error, :timeout} end)
      assert http_request(path) == "unavailable\n"

      :ok = UDSServer.configure_runtime("agent-1", 2, [])
      reply_with(fn _, _ -> flunk("missing capability must not reach Core") end)
      assert http_request(path) == "unavailable\n"

      :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
      stop_supervised!(Journal)
      assert http_request(path) == "unavailable\n"
    end

    test "rejects duplicate keys, overlong frames and idle clients before Core",
         %{basic_socket: path} do
      reply_with(fn _, _ -> flunk("invalid frame must not reach Core") end)

      duplicate = ~s({"version":1,"mode":"basic","username":"a","password":"x","password":"y"})
      assert http_frame(path, duplicate <> "\n") == "deny\n"
      assert http_frame(path, String.duplicate("x", 8193) <> "\n") == "deny\n"
      assert http_frame(path, "") == "deny\n"

      {:ok, events} = Journal.batch()
      assert Enum.all?(events, &(&1["operation"] == "authenticate"))
    end

    test "validates protocol fields and verifier format strictly", %{http_verifier: verifier} do
      valid = http_params()

      for change <- [
            %{"version" => 2},
            %{"mode" => "proxy"},
            %{"username" => ""},
            %{"username" => "colon:user"},
            %{"username" => "control\nuser"},
            %{"username" => String.duplicate("u", 129)},
            %{"password" => ""},
            %{"password" => "control\rpassword"},
            %{"password" => String.duplicate("x", 1025)},
            %{"other" => "value"}
          ] do
        frame = Jason.encode!(Map.merge(valid, change)) <> "\n"
        assert {:error, :invalid_request} = HTTPAuth.parse_request(frame, "basic")
      end

      assert {:error, :invalid_request} = HTTPAuth.parse_request(Jason.encode!(valid), "basic")
      assert {:error, :invalid_password} = HTTPAuth.hash_password(<<255>>)
      assert HTTPAuth.verify(http_document(verifier, "proxy"), valid) == :unavailable

      for value <- [
            "raw-password",
            http_document("bcrypt-verifier"),
            http_document(String.replace(verifier, "$600000$", "$1$")),
            http_document(String.trim_trailing(verifier, "=")),
            ~s({"version":1,"mode":"basic","users":{}}),
            ~s({"version":1,"mode":"basic","users":{"u":"x","u":"y"}})
          ] do
        assert HTTPAuth.verify(value, valid) == :unavailable
      end
    end

    test "configuration admits compare-only fields with no systemd unit selector" do
      for field <- ["http_basic", "http_proxy"] do
        config = %{
          "socket_dir" => "/run/secrethub-credentials",
          "providers" => %{"caddy" => %{"entry_id" => @entry, "field" => field}}
        }

        assert {:ok, %{endpoints: [%{field: ^field}]}} =
                 Provider.parse_config(Jason.encode!(config))

        bad = put_in(config, ["providers", "caddy", "units"], ["caddy.service"])
        assert {:error, _} = Provider.parse_config(Jason.encode!(bad))
        unknown = put_in(config, ["providers", "caddy", "value"], "ignored-value")
        assert {:error, _} = Provider.parse_config(Jason.encode!(unknown))
      end
    end

    test "limits password work globally across independently configured sockets", %{tmp_dir: dir} do
      stop_supervised!(Provider)
      owner = self()

      resolver = fn socket, _entry, _field, _ctx ->
        send(owner, {:auth_worker, self()})

        receive do
          :release -> :gen_tcp.send(socket, "deny\n")
        after
          3000 -> :gen_tcp.send(socket, "unavailable\n")
        end
      end

      config = %{
        socket_dir: short_dir(dir),
        allowed_uids: [current_uid()],
        endpoints:
          Enum.map(
            ~w(one two three),
            &%{name: &1, entry_id: @entry, field: "http_basic", units: []}
          )
      }

      start_supervised!({Provider, config: config, resolver: resolver})

      clients =
        for name <- ~w(one one two two),
            do:
              Task.async(fn -> http_frame(Path.join(config.socket_dir, name <> ".sock"), "") end)

      workers =
        for _ <- 1..4 do
          assert_receive {:auth_worker, worker}, 1000
          worker
        end

      assert http_frame(Path.join(config.socket_dir, "three.sock"), "") == "unavailable\n"
      refute_receive {:auth_worker, _worker}, 100
      Enum.each(workers, &send(&1, :release))
      assert Enum.all?(Enum.map(clients, &Task.await(&1, 4000)), &(&1 == "deny\n"))
    end

    test "cleanup preserves a file replacing the authentication socket", %{basic_socket: path} do
      File.rename!(path, path <> ".old")
      File.write!(path, "replacement-file")
      stop_supervised!(Provider)
      assert File.read!(path) == "replacement-file"
    end
  end

  describe "static secret publication" do
    setup do
      :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1", "secret_write_v1"])
    end

    test "secret_put is forwarded with audit correlation and returns no value", %{path: path} do
      socket = connect(path)

      reply_with(fn "secret:write", payload ->
        assert payload["path"] == "backplane.llm.openai-main"
        assert payload["data"] == %{"api_key" => "sk-canary"}
        assert is_binary(payload["audit_request_id"]) and is_binary(payload["audit_attempt_id"])
        refute Map.has_key?(payload, "expected_version")
        refute Map.has_key?(payload, "agent_id")

        {:ok,
         %{
           "status" => "created",
           "path" => payload["path"],
           "version" => 1,
           "audit_event_id" => Ecto.UUID.generate()
         }}
      end)

      response =
        request(socket, "secret_put", %{
          "path" => "backplane.llm.openai-main",
          "data" => %{"api_key" => "sk-canary"}
        })

      assert %{
               "status" => "ok",
               "data" => %{
                 "status" => "created",
                 "path" => "backplane.llm.openai-main",
                 "version" => 1
               }
             } = response

      await_phases(4)
      assert {:ok, events} = Journal.batch()

      assert Enum.all?(events, &(&1["schema_version"] == 2 and &1["operation"] == "secret_write"))
      assert Enum.any?(events, &(&1["secret_path"] == "backplane.llm.openai-main"))
      refute Jason.encode!([response, events]) =~ "sk-canary"
    end

    test "Core conflicts, denials and lost replies keep distinct codes", %{path: path} do
      socket = connect(path)
      delete = %{"path" => "backplane.llm.openai-main", "expected_version" => 3}

      reply_with(fn "secret:delete", %{"expected_version" => 3} ->
        {:error, %{"reason" => "CONFLICT"}}
      end)

      assert %{"error" => %{"code" => "CONFLICT"}} = request(socket, "secret_delete", delete)

      reply_with(fn "secret:delete", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)
      assert %{"error" => %{"code" => "FORBIDDEN"}} = request(socket, "secret_delete", delete)

      # A mutation whose reply is lost may have been applied.
      reply_with(fn "secret:delete", _ -> {:error, :timeout} end)
      assert %{"error" => %{"code" => "UNCONFIRMED"}} = request(socket, "secret_delete", delete)
    end

    test "invalid requests and unnegotiated Cores never reach Core", %{path: path} do
      socket = connect(path)
      reply_with(fn _, _ -> flunk("Core must not be called") end)

      for params <- [
            %{"path" => "Upper.Case", "data" => %{"k" => "v"}},
            %{"path" => "host-credentials.x.generic", "data" => %{"k" => "v"}},
            %{"path" => "backplane.k", "data" => %{"k" => 1}}
          ] do
        assert %{"error" => %{"code" => "INVALID_REQUEST"}} =
                 request(socket, "secret_put", params)
      end

      :ok = UDSServer.configure_runtime("agent-1", 2, ["host_credentials_v1"])
      socket = connect(path)

      assert %{"error" => %{"code" => "INCOMPATIBLE_VERSION"}} =
               request(socket, "secret_put", %{"path" => "backplane.k", "data" => %{"k" => "v"}})
    end
  end

  ## Helpers

  defp provider_config(dir, count) do
    %{
      socket_dir: short_dir(dir),
      allowed_uids: [current_uid()],
      endpoints:
        for index <- 1..count do
          %{name: "credential-#{index}", entry_id: @entry, field: "value", units: []}
        end
    }
  end

  defp http_document(verifier, mode \\ "basic"),
    do: Jason.encode!(%{"version" => 1, "mode" => mode, "users" => %{"caddy-user" => verifier}})

  defp http_params,
    do: %{
      "version" => 1,
      "mode" => "basic",
      "username" => "caddy-user",
      "password" => "caddy-test-password"
    }

  defp http_request(path, changes \\ %{}),
    do: http_frame(path, Jason.encode!(Map.merge(http_params(), changes)) <> "\n")

  defp http_frame(path, frame) do
    {:ok, socket} =
      :gen_tcp.connect(
        {:local, to_charlist(path)},
        0,
        [:binary, packet: :raw, active: false],
        1000
      )

    :ok = :gen_tcp.send(socket, frame)
    read_until_closed(socket, "")
  end

  defp generic,
    do: %{"namespace" => "generic", "service" => "svc", "account" => "u"}

  defp get_response(value, binding, source) do
    %{
      "entry_id" => @entry,
      "namespace" => "generic",
      "source_kind" => "owned",
      "resource" => "host-credentials.agent.generic.#{@entry}",
      "binding_revision" => binding,
      "source_revision" => source,
      "secret_version" => 1,
      "username" => "u",
      "value" => value,
      "audit_event_id" => Ecto.UUID.generate()
    }
  end

  defp reply_with(fun), do: CredentialCoreFixture.set(fun)

  defp connect(path) do
    {:ok, socket} =
      :gen_tcp.connect(
        {:local, to_charlist(path)},
        0,
        [:binary, packet: :line, buffer: 65_536, active: false],
        1000
      )

    on_exit(fn -> :gen_tcp.close(socket) end)
    socket
  end

  defp send_frame(socket, id, action, params) do
    :ok =
      :gen_tcp.send(
        socket,
        Jason.encode!(%{request_id: id, action: action, params: params}) <> "\n"
      )
  end

  defp request(socket, action, params, id \\ Ecto.UUID.generate()) do
    send_frame(socket, id, action, params)
    recv(socket)
  end

  defp recv(socket) do
    {:ok, line} = :gen_tcp.recv(socket, 0, 10_000)
    Jason.decode!(line)
  end

  defp read_all(path) do
    {:ok, socket} =
      :gen_tcp.connect(
        {:local, to_charlist(path)},
        0,
        [:binary, packet: :raw, active: false],
        1000
      )

    read_until_closed(socket, "")
  end

  defp read_until_closed(socket, acc) do
    case :gen_tcp.recv(socket, 0, 5_000) do
      {:ok, data} -> read_until_closed(socket, acc <> data)
      {:error, :closed} -> acc
    end
  end

  # Unix socket paths are limited to 108 bytes; ExUnit tmp_dir paths are longer.
  defp short_dir(_dir) do
    dir = Path.join(System.tmp_dir!(), "shp-#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf(dir) end)
    dir
  end

  defp current_uid do
    {:ok, %{uid: uid}} = File.stat("/proc/self")
    uid
  end

  defp await_completed(_socket, _count, 0), do: flunk("timing observations incomplete")

  defp await_completed(socket, count, attempts) do
    case request(socket, "credential_timings", %{}) do
      %{"data" => %{"handler_count" => ^count} = data} ->
        data

      _ ->
        Process.sleep(10)
        await_completed(socket, count, attempts - 1)
    end
  end

  defp await_phases(expected, attempts \\ 300)
  defp await_phases(_, 0), do: flunk("audit phases were not persisted")

  defp await_phases(expected, attempts) do
    case Journal.batch() do
      {:ok, events} when length(events) >= expected ->
        :ok

      _ ->
        Process.sleep(10)
        await_phases(expected, attempts - 1)
    end
  end
end

defmodule SecretHub.Agent.CredentialCoreFixture do
  @moduledoc false
  use GenServer

  def start_link(opts),
    do: GenServer.start_link(__MODULE__, opts, name: SecretHub.Agent.Connection)

  def set(fun), do: GenServer.call(SecretHub.Agent.Connection, {:set, fun})
  def set_ready(ready), do: GenServer.call(SecretHub.Agent.Connection, {:set_ready, ready})

  @impl true
  def init(opts), do: {:ok, %{owner: Keyword.fetch!(opts, :owner), reply: nil, ready: true}}

  @impl true
  def handle_cast({:sync_uds_runtime, _server}, state), do: {:noreply, state}

  @impl true
  def handle_call({:set, fun}, _from, state), do: {:reply, :ok, %{state | reply: fun}}

  def handle_call({:set_ready, ready}, _from, state), do: {:reply, :ok, %{state | ready: ready}}
  def handle_call(:host_credentials_ready, _from, state), do: {:reply, state.ready, state}

  # Mirrors Connection: replies are produced concurrently, outside this process.
  def handle_call({:credential_request, operation, payload, _timeout}, from, state) do
    reply = state.reply

    case Task.Supervisor.start_child(SecretHub.Agent.HostCredentials.Tasks, fn ->
           result =
             try do
               reply.(operation, payload)
             rescue
               error in ExUnit.AssertionError -> {:error, %{"reason" => inspect(error.message)}}
             end

           GenServer.reply(from, result)
         end) do
      {:ok, _} -> {:noreply, state}
      {:error, :max_children} -> {:reply, {:error, :busy}, state}
    end
  end

  def handle_call({:secret_write_request, operation, payload, timeout}, from, state),
    do: handle_call({:credential_request, "secret:" <> operation, payload, timeout}, from, state)
end
