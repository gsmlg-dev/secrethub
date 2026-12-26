defmodule SecretHub.Agent.CredentialOutcomeCore do
  @moduledoc false
  use GenServer

  def start_link(_opts),
    do: GenServer.start_link(__MODULE__, nil, name: SecretHub.Agent.Connection)

  def reply_with(reply), do: GenServer.call(SecretHub.Agent.Connection, {:reply_with, reply})

  @impl true
  def init(_opts), do: {:ok, nil}

  @impl true
  def handle_call({:reply_with, reply}, _from, _state), do: {:reply, :ok, reply}

  def handle_call({:credential_request, operation, payload, _timeout}, _from, reply),
    do: {:reply, reply.(operation, payload), reply}
end

defmodule SecretHub.Agent.HostCredentialOutcomesTest do
  use ExUnit.Case, async: false

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.{Cache, CredentialOutcomeCore}
  alias SecretHub.Agent.HostCredentials.LocalAPI

  @moduletag :tmp_dir
  @entry "11111111-2222-4333-8444-555555555555"
  @agent "agent-outcomes"

  setup %{tmp_dir: dir} do
    {:ok, _} = Application.ensure_all_started(:telemetry)
    start_supervised!({Journal, state_dir: dir})
    start_supervised!(Cache)
    start_supervised!(CredentialOutcomeCore)
    :ok
  end

  test "missing or invalid Core mutation replies retain an unknown outcome in the local API and audit" do
    for action <- ~w(credential_put credential_delete),
        reply <- [
          {:error, :unconfirmed},
          {:error, :timeout},
          {:error, :closed},
          {:ok, %{}},
          {:ok, %{"status" => "unexpected"}},
          {:ok, %{"entries" => []}},
          {:error, %{"reason" => ""}}
        ] do
      CredentialOutcomeCore.reply_with(fn _operation, _payload -> reply end)
      assert %{"error" => %{"code" => "UNCONFIRMED"}} = request(action, params(action))
    end

    {:ok, events} = Journal.batch()
    terminal = Enum.filter(events, &(&1["phase"] == "response_sent"))
    assert length(terminal) == 14

    assert Enum.all?(
             terminal,
             &(&1["outcome"] == "unknown" and &1["reason_code"] == "unconfirmed")
           )

    refute Jason.encode!(events) =~ "test-only-value"
  end

  test "known pre-dispatch refusals and confirmed Core rejections stay distinct" do
    for action <- ~w(credential_put credential_delete),
        {reply, code} <- [
          {{:error, :not_connected}, "UNAVAILABLE"},
          {{:error, :busy}, "BUSY"},
          {{:error, %{"reason" => "FORBIDDEN"}}, "FORBIDDEN"},
          {{:error, %{"reason" => "UNAVAILABLE"}}, "UNAVAILABLE"}
        ] do
      CredentialOutcomeCore.reply_with(fn _operation, _payload -> reply end)
      assert %{"error" => %{"code" => ^code}} = request(action, params(action))
    end

    {:ok, events} = Journal.batch()

    refute Enum.any?(events, fn event ->
             event["phase"] == "response_sent" and event["reason_code"] == "unconfirmed"
           end)
  end

  test "audit refusal before dispatch is distinct from failure after a Core acknowledgement" do
    owner = self()

    CredentialOutcomeCore.reply_with(fn "put", _payload ->
      send(owner, {:committed, self()})

      receive do
        :acknowledge -> {:ok, %{"status" => "created"}}
      end
    end)

    caller = Task.async(fn -> request("credential_put", params("credential_put")) end)
    assert_receive {:committed, core}
    stop_supervised!(Journal)
    send(core, :acknowledge)
    assert %{"error" => %{"code" => "UNCONFIRMED"}} = Task.await(caller)

    CredentialOutcomeCore.reply_with(fn _, _ -> flunk("no Core call without audit admission") end)

    assert %{"error" => %{"code" => "AUDIT_UNAVAILABLE"}} =
             request("credential_put", params("credential_put"))
  end

  test "references and legacy cache entries are read through without sending known revisions" do
    for cached <- [
          get_response("stale-reference", "reference"),
          get_response("stale-legacy", "owned") |> Map.delete("source_kind")
        ] do
      Cache.put(cache_key(), cached)

      CredentialOutcomeCore.reply_with(fn "get", payload ->
        assert payload["known"] == nil
        {:ok, get_response("current-reference", "reference")}
      end)

      assert %{"data" => %{"value" => "current-reference"}} =
               request("credential_get", %{"entry_id" => @entry})

      assert {:error, :not_found} = Cache.get_entry(cache_key())

      CredentialOutcomeCore.reply_with(fn "get", payload ->
        assert payload["known"] == nil
        {:ok, get_response("rotated-reference", "reference")}
      end)

      assert %{"data" => %{"value" => "rotated-reference"}} =
               request("credential_get", %{"entry_id" => @entry})

      assert {:error, :not_found} = Cache.get_entry(cache_key())
    end
  end

  test "an older Core cannot validate cached reference plaintext with not_modified" do
    Cache.put(cache_key(), get_response("must-not-be-released", "reference"))

    CredentialOutcomeCore.reply_with(fn "get", payload ->
      assert payload["known"] == nil
      {:ok, unchanged("reference")}
    end)

    assert %{"error" => %{"code" => "UNAVAILABLE"}} =
             response = request("credential_get", %{"entry_id" => @entry})

    refute Jason.encode!(response) =~ "must-not-be-released"
    assert {:error, :not_found} = Cache.get_entry(cache_key())
  end

  test "owned cache entries still require a fresh Core validation before release" do
    CredentialOutcomeCore.reply_with(fn "get", payload ->
      assert payload["known"] == nil
      {:ok, get_response("owned-value", "owned")}
    end)

    assert %{"data" => %{"value" => "owned-value"}} =
             request("credential_get", %{"entry_id" => @entry})

    CredentialOutcomeCore.reply_with(fn "get", payload ->
      assert payload["known"] == %{
               "entry_id" => @entry,
               "binding_revision" => 1,
               "source_revision" => 1
             }

      {:ok, unchanged("owned")}
    end)

    assert %{"data" => %{"value" => "owned-value"}} =
             request("credential_get", %{"entry_id" => @entry})

    CredentialOutcomeCore.reply_with(fn "get", _ -> {:error, %{"reason" => "FORBIDDEN"}} end)

    assert %{"error" => %{"code" => "FORBIDDEN"}} =
             request("credential_get", %{"entry_id" => @entry})

    assert {:error, :not_found} = Cache.get_entry(cache_key())
  end

  defp params("credential_put"),
    do: Map.put(params("credential_delete"), "value", "test-only-value")

  defp params(_action),
    do: %{"namespace" => "generic", "service" => "outcome-test", "account" => "user"}

  defp cache_key,
    do: {:host_credential, @agent, "host-credential:" <> Jason.encode!(%{"entry_id" => @entry})}

  defp get_response(value, kind) do
    %{
      "entry_id" => @entry,
      "namespace" => "generic",
      "source_kind" => kind,
      "username" => "user",
      "value" => value,
      "binding_revision" => 1,
      "source_revision" => 1
    }
  end

  defp unchanged(kind),
    do: get_response("", kind) |> Map.drop(~w(username value)) |> Map.put("not_modified", true)

  defp request(action, params) do
    {:ok, listener} =
      :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}, active: false, packet: :line])

    {:ok, port} = :inet.port(listener)
    request_id = Ecto.UUID.generate()

    server =
      Task.async(fn ->
        {:ok, socket} = :gen_tcp.accept(listener, 2_000)

        try do
          LocalAPI.handle(socket, request_id, action, params, %{agent_id: @agent, timeout: 1_000})
        after
          :gen_tcp.close(socket)
        end
      end)

    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :line], 2_000)

    try do
      {:ok, line} = :gen_tcp.recv(socket, 0, 3_000)
      response = Jason.decode!(line)
      assert response["request_id"] == request_id
      Task.await(server)
      response
    after
      :gen_tcp.close(socket)
      :gen_tcp.close(listener)
    end
  end
end
