defmodule SecretHub.Agent.HostCredentialReadinessTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO
  alias SecretHub.Agent.HostCredentials.Readiness

  test "waits for delayed startup and an explicit ready response without requesting a secret" do
    owner = self()

    path =
      listener(
        fn attempt, request ->
          send(owner, {:request, request})
          response(attempt >= 2)
        end,
        delay: 100
      )

    assert Readiness.wait(path, 2_000) == :ok

    for _ <- 1..3 do
      assert_receive {:request,
                      %{
                        "request_id" => "credential-readiness",
                        "action" => "credential_ready",
                        "params" => %{}
                      }}
    end
  end

  test "an existing socket that never negotiates readiness times out" do
    path = listener(fn _, _ -> response(false) end)
    started = System.monotonic_time(:millisecond)
    assert Readiness.wait(path, 120) == {:error, :timeout}
    assert System.monotonic_time(:millisecond) - started < 1_000
  end

  test "a connected socket that sends no response is bounded by the overall deadline" do
    path =
      listener(fn _, _ ->
        receive do
          :reply -> response(true)
        end
      end)

    started = System.monotonic_time(:millisecond)
    assert Readiness.wait(path, 100) == {:error, :timeout}
    assert System.monotonic_time(:millisecond) - started < 1_000
  end

  test "does not accept EOF, malformed or unrelated readiness responses" do
    for reply <- [
          "",
          "not json\n",
          response("true"),
          Jason.encode!(%{request_id: "other", status: "ok", data: %{ready: true}}) <> "\n",
          String.duplicate("x", 4_097) <> "\n"
        ] do
      path = listener(fn _, _ -> reply end)
      assert Readiness.wait(path, 50) == {:error, :timeout}
    end
  end

  test "a new invocation never reuses previous readiness" do
    ready = :atomics.new(1, [])
    :atomics.put(ready, 1, 1)
    path = listener(fn _, _ -> response(:atomics.get(ready, 1) == 1) end)
    assert Readiness.wait(path, 1_000) == :ok
    :atomics.put(ready, 1, 0)
    assert Readiness.wait(path, 100) == {:error, :timeout}
  end

  test "CLI exits nonzero on a missing Agent and gives an actionable redacted diagnostic" do
    path = socket_path()

    diagnostic =
      capture_io(:stderr, fn ->
        assert Readiness.run(["--socket", path, "--timeout-ms", "20"]) == 1
      end)

    assert diagnostic =~ "timed out after 20 ms"
    assert diagnostic =~ "enrollment"
    assert diagnostic =~ "host_credentials_v1"
  end

  test "CLI succeeds silently" do
    path = listener(fn _, _ -> response(true) end)
    assert capture_io(fn -> assert Readiness.run(["--socket", path]) == 0 end) == ""
  end

  test "CLI rejects invalid arguments, duplicate options and unbounded timeouts" do
    path = socket_path()

    for args <- [
          [],
          ["--socket", "relative"],
          ["--socket", path, "--timeout-ms", "0"],
          ["--socket", path, "--timeout-ms", "60001"],
          ["--socket", path, "--timeout-ms", "unknown"],
          ["--socket", path, "--socket", path],
          ["--socket", path, "--timeout-ms", "10", "--timeout-ms", "20"]
        ] do
      assert capture_io(:stderr, fn -> assert Readiness.run(args) == 2 end) =~ "Usage:"
    end
  end

  defp response(ready) do
    Jason.encode!(%{request_id: "credential-readiness", status: "ok", data: %{ready: ready}}) <>
      "\n"
  end

  defp listener(reply, opts \\ []) do
    path = socket_path()
    owner = self()
    delay = Keyword.get(opts, :delay, 0)

    start_supervised!(
      {Task,
       fn ->
         Process.sleep(delay)

         {:ok, socket} =
           :gen_tcp.listen(0, [
             :binary,
             active: false,
             packet: :line,
             ifaddr: {:local, to_charlist(path)}
           ])

         send(owner, {:listening, path})
         serve(socket, reply, 0)
       end},
      id: path
    )

    on_exit(fn -> File.rm(path) end)
    if delay == 0, do: assert_receive({:listening, ^path}, 1_000)
    path
  end

  defp serve(listener, reply, attempt) do
    {:ok, socket} = :gen_tcp.accept(listener)

    try do
      {:ok, line} = :gen_tcp.recv(socket, 0, 1_000)
      :gen_tcp.send(socket, reply.(attempt, Jason.decode!(line)))
    after
      :gen_tcp.close(socket)
    end

    serve(listener, reply, attempt + 1)
  end

  defp socket_path,
    do: Path.join(System.tmp_dir!(), "sh-ready-#{System.unique_integer([:positive])}.sock")
end
