defmodule SecretHub.Agent.Kubernetes.MountTest do
  use ExUnit.Case

  import ExUnit.CaptureLog, only: [capture_log: 2]
  require Logger

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.Kubernetes.Mount
  alias SecretHub.Agent.Kubernetes.V1alpha1.MountRequest

  @paths ~w(test.one test.two test.three)
  @token "transient.header.signature"
  @test_contents "synthetic-value-to-exclude-from-audit"

  setup do
    {:ok, _} = Application.ensure_all_started(:telemetry)
    dir = Path.join(System.tmp_dir!(), "secrethub-csi-wal-#{Ecto.UUID.generate()}")
    journal = start_supervised!({Journal, state_dir: dir, name: __MODULE__})

    mount_sessions =
      start_supervised!({DynamicSupervisor, strategy: :one_for_one, max_children: 16})

    on_exit(fn -> File.rm_rf!(dir) end)
    {:ok, journal: journal, mount_sessions: mount_sessions, dir: dir}
  end

  test "failing source two stops source three and cannot attest delivery", context do
    test_pid = self()

    read = fn request, _timeout ->
      send(test_pid, {:read, request})

      case request["path"] do
        "test.one" -> core_value()
        "test.two" -> {:error, %{"reason" => "permission_denied"}}
        "test.three" -> flunk("unattempted third source was read")
      end
    end

    assert {:error, :permission_denied} =
             mount(context, read, fn _ -> flunk("partial response reached transport") end)

    assert_receive {:read,
                    %{
                      "path" => "test.one",
                      "audit_request_id" => one,
                      "audit_attempt_id" => one_attempt
                    } = sent_one}

    assert_receive {:read,
                    %{
                      "path" => "test.two",
                      "audit_request_id" => two,
                      "audit_attempt_id" => two_attempt
                    }}

    refute Map.has_key?(sent_one, "token")
    refute one == two
    refute one_attempt == two_attempt
    refute_receive {:read, %{"path" => "test.three"}}

    {:ok, events} = Journal.batch(context.journal)
    assert MapSet.size(MapSet.new(events, & &1["client_correlation_id"])) == 1

    assert phases(events, "test.one") == [
             {"admitted", "none"},
             {"attempt", "none"},
             {"response_failed", "projection_aborted"}
           ]

    assert phases(events, "test.two") == [
             {"admitted", "none"},
             {"attempt", "none"},
             {"response_failed", "permission_denied"}
           ]

    assert phases(events, "test.three") == [{"admitted", "none"}]
    assert {:ok, %{"active_v3_reservations" => 0}} = Journal.health(context.journal)
    wal = File.read!(Path.join(context.dir, "access-audit/observations.wal"))
    refute String.contains?(wal, [@token, @test_contents])
  end

  test "records transport only after the observable full-response send", context do
    send_response = fn response ->
      {:ok, before_send} = Journal.batch(context.journal)
      assert Enum.count(before_send, &(&1["phase"] == "release_intent")) == 3
      refute Enum.any?(before_send, &(&1["phase"] == "response_sent"))
      assert Enum.map(response.files, & &1.contents) == List.duplicate(@test_contents, 3)

      assert Enum.map(response.object_version, &{&1.id, &1.version}) ==
               Enum.map(@paths, &{"static:#{&1}", "v2:r3"})

      :ok
    end

    assert :ok = mount(context, fn _, _ -> core_value() end, send_response)
    {:ok, events} = Journal.batch(context.journal)
    assert Enum.count(events, &(&1["phase"] == "response_sent")) == 3
  end

  test "rejects unnegotiated runtime and unavailable journal before requesting Core data",
       context do
    read = fn _, _ -> flunk("read was attempted") end
    send_response = fn _ -> flunk("transport was attempted") end

    assert {:error, :capability_unavailable} =
             mount(context, read, send_response,
               route: fn -> {:error, :capability_unavailable} end
             )

    assert {:error, :audit_unavailable} =
             mount(context, read, send_response, journal: :nonexistent_workload_journal)
  end

  test "cancellation aborts earlier reads and leaves no workload material in retained evidence",
       context do
    test_pid = self()

    read = fn
      %{"path" => "test.one"}, _timeout ->
        core_value()

      %{"path" => "test.two"}, _timeout ->
        send(test_pid, :second_core_read)

        receive do
          :release -> core_value()
        end

      _request, _timeout ->
        send(test_pid, :unexpected_core_read)
        core_value()
    end

    logs =
      capture_log([level: :debug], fn ->
        {caller, monitor} =
          spawn_monitor(fn ->
            mount(context, read, fn _response -> send(test_pid, :unexpected_transport) end)
          end)

        try do
          assert_receive :second_core_read, 2_000
          assert {:ok, %{"active_v3_reservations" => 3}} = Journal.health(context.journal)
          Process.exit(caller, :shutdown)
          assert_receive {:DOWN, ^monitor, :process, ^caller, :shutdown}, 2_000
          wait_for_reservations(context.journal, 100)
          Logger.warning("provider cancellation fixture settled")
        after
          Process.exit(caller, :kill)
        end
      end)

    {:ok, events} = Journal.batch(context.journal)
    assert {"response_failed", "projection_aborted"} in phases(events, "test.one")
    assert {"response_failed", "connection_closed"} in phases(events, "test.two")
    assert phases(events, "test.three") == [{"admitted", "none"}]
    refute Enum.any?(events, &(&1["phase"] in ["release_intent", "response_sent"]))
    refute_receive :unexpected_core_read
    refute_receive :unexpected_transport

    assert logs =~ "provider cancellation fixture settled"

    files = context.dir |> Path.join("**/*") |> Path.wildcard(match_dot: true)
    assert Path.join(context.dir, "access-audit/observations.wal") in files

    file_contents = files |> Enum.filter(&File.regular?/1) |> Enum.map(&File.read!/1)
    evidence = [logs, Jason.encode!(events) | files ++ file_contents]

    patterns =
      Enum.flat_map([@token, @test_contents], fn value ->
        [
          value,
          Base.encode64(value, padding: false),
          Base.url_encode64(value, padding: false),
          Base.encode16(value, case: :lower),
          Base.encode16(value, case: :upper)
        ]
      end)

    leaked_workload_material? = Enum.any?(evidence, &(:binary.match(&1, patterns) != :nomatch))
    refute leaked_workload_material?, "cancelled Mount left synthetic data in retained evidence"
  end

  defp mount(context, read, send_response, override \\ []) do
    mount_options = [
      journal: context.journal,
      sessions: context.mount_sessions,
      route: fn -> {:ok, {self(), make_ref(), "agent"}} end,
      verify: fn _, _, _, _, _, _ -> {:ok, assertion()} end,
      read: read,
      send_response: send_response
    ]

    Mount.run(request(), %{audience: "secrethub"}, Keyword.merge(mount_options, override))
  end

  defp request do
    objects =
      Enum.map(@paths, fn path ->
        %{
          "path" => path,
          "files" => [%{"file" => path, "format" => "text", "field" => "password"}]
        }
      end)

    token =
      Jason.encode!(%{
        "secrethub" => %{"token" => @token, "expirationTimestamp" => "2099-01-01T00:00:00Z"}
      })

    %MountRequest{
      attributes:
        Jason.encode!(%{
          "formatVersion" => "1",
          "objects" => Jason.encode!(objects),
          "csi.storage.k8s.io/serviceAccount.tokens" => token
        }),
      secrets: "null"
    }
  end

  defp assertion do
    now = DateTime.utc_now()

    %{
      "cluster_id" => Ecto.UUID.generate(),
      "node_name" => "node",
      "node_uid" => "node-uid",
      "namespace" => "csi-fixture",
      "service_account_name" => "reader",
      "service_account_uid" => "sa-uid",
      "pod_name" => "reader",
      "pod_uid" => "pod-uid",
      "verified_at" => DateTime.to_iso8601(now),
      "expires_at" => now |> DateTime.add(30) |> DateTime.to_iso8601()
    }
  end

  defp core_value do
    {:ok,
     %{
       "value" => %{"password" => @test_contents},
       "value_format" => "structured",
       "version" => 2,
       "revision" => 3,
       "workload_binding_id" => Ecto.UUID.generate(),
       "workload_binding_revision" => 1,
       "audit_event_id" => Ecto.UUID.generate()
     }}
  end

  defp phases(events, path) do
    for event <- events, event["secret_path"] == path, do: {event["phase"], event["reason_code"]}
  end

  defp wait_for_reservations(_journal, 0), do: flunk("Mount reservations did not settle")

  defp wait_for_reservations(journal, attempts) do
    case Journal.health(journal) do
      {:ok, %{"active_v3_reservations" => 0}} ->
        :ok

      _ ->
        Process.sleep(10)
        wait_for_reservations(journal, attempts - 1)
    end
  end
end
