defmodule SecretHub.CLI.CredentialLimitsTest do
  use ExUnit.Case, async: true

  alias SecretHub.CLI.Commands.CredentialCommands
  alias SecretHub.CLI.{DockerCredential, ExecResolver}

  @id "11111111-2222-4333-8444-555555555555"

  test "service startup rejects invalid maps and oversized entry sets before reading credentials" do
    client = fn _, _, _ -> flunk("must validate the entire mapping first") end
    entry = %{"entry_id" => @id, "field" => "value"}
    env = Map.new(1..129, &{"ENV_#{&1}", entry})

    assert {:error, "map has more than 128 entries"} =
             ExecResolver.resolve(Jason.encode!(%{"env" => env}), client: client)

    for json <- [
          "{",
          "[]",
          ~s({"env":{},"extra":"private-marker"}),
          Jason.encode!(%{
            "env" => %{"A" => entry, "B" => Map.put(entry, "allow_empty", "private-marker")}
          })
        ] do
      assert {:error, message} = ExecResolver.resolve(json, client: client)
      refute message =~ "private-marker"
    end
  end

  test "resolved environment enforces the byte limit including name and NUL framing" do
    # Each NAME adds 5 bytes plus '=' and NUL. All values fit the per-credential limit.
    env = Map.new(1000..1063, &{"N#{&1}", %{"entry_id" => @id, "field" => "value"}})
    json = Jason.encode!(%{"env" => env})

    resolve = fn bytes ->
      value = String.duplicate("x", bytes)
      ExecResolver.resolve(json, client: fn _, _, _ -> {:ok, %{"value" => value}} end)
    end

    assert {:ok, records} = resolve.(16_384 - 7)
    assert byte_size(records) == 1_048_576
    assert {:error, "resolved environment exceeds 1048576 bytes"} = resolve.(16_384 - 6)
  end

  test "credential put requires a selector and successful stdin before an Agent mutation" do
    reject = fn _, _, _ -> flunk("unexpected mutation") end
    stdin = fn -> flunk("must reject the selector before reading input") end

    for args <- [~w(put --entry-id #{@id}), ~w(put --namespace git), ~w(put --service svc)] do
      assert {"", 2, [_]} = CredentialCommands.run(args, stdin, client: reject)
    end

    assert {"", 2, [_]} =
             CredentialCommands.run(
               ~w(put --namespace docker --service example.org),
               fn -> :eof end,
               client: reject
             )
  end

  test "unconfirmed put keeps exact selector and socket without exposing input or retrying" do
    args = ~w(put --namespace git --authority https --service example.org --context a/b
      --account user --username deploy --agent-socket /run/agent.sock)

    client = fn "credential_put", request, [socket_path: "/run/agent.sock"] ->
      send(self(), {:write, request})
      {:error, "UNCONFIRMED"}
    end

    assert {"", 1, [message]} =
             CredentialCommands.run(args, fn -> "private-marker" end, client: client)

    assert message =~ "UNCONFIRMED"
    refute message =~ "private-marker"

    assert_received {:write,
                     %{
                       "authority" => "https",
                       "service" => "example.org",
                       "context" => "a/b",
                       "account" => "user",
                       "username" => "deploy",
                       "value" => "private-marker"
                     }}

    refute_received {:write, _}
  end

  test "Docker refuses cyclic and malformed registry pages without returning partial usernames" do
    cyclic = fn "credential_list", _, _ ->
      {:ok,
       %{
         "entries" => [%{"service" => "registry", "username" => "private-marker"}],
         "next_cursor" => @id
       }}
    end

    assert {"credential list failed: TOO_MANY_PAGES\n", 1, []} =
             DockerCredential.run("list", "", client: cyclic)

    malformed = fn _, _, _ -> {:ok, %{"entries" => "private-marker"}} end

    assert {"credential list failed: invalid Agent response\n", 1, []} =
             DockerCredential.run("list", "", client: malformed)
  end
end
