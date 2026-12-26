defmodule SecretHub.CLI.CredentialTransportTest do
  use ExUnit.Case, async: true

  alias SecretHub.CLI.AgentClient

  for action <- ~w(credential_put credential_delete) do
    @action action

    test "#{action} distinguishes a missing socket from a lost reply" do
      path = socket_path()

      assert {:error, "Agent unavailable"} =
               AgentClient.credential(@action, params(@action), socket_path: path)

      {path, server} = agent(fn _socket, _request -> :ok end)

      assert {:error, "UNCONFIRMED"} =
               AgentClient.credential(@action, params(@action), socket_path: path)

      assert_receive {:received, %{"action" => @action}}
      Task.await(server)
    end

    test "#{action} does not accept an invalid or unrelated acknowledgement" do
      replies = [
        fn _request -> "not-json\n" end,
        fn _request -> <<255, ?\n>> end,
        fn _request -> "{\"status\":\"ok\"" end,
        fn _request -> String.duplicate("x", 65_537) <> "\n" end,
        fn request -> encode(request, %{status: "ok", data: nil}) end,
        fn request -> encode(request, %{status: "ok", data: %{}}) end,
        fn request -> encode(request, %{status: "ok", data: %{status: "unexpected"}}) end,
        fn request -> encode(request, %{status: "error", error: %{code: ""}}) end,
        fn _request ->
          Jason.encode!(%{
            request_id: "another-request",
            status: "error",
            error: %{code: "FORBIDDEN"}
          }) <> "\n"
        end
      ]

      for reply <- replies do
        {path, server} = agent(fn socket, request -> :gen_tcp.send(socket, reply.(request)) end)

        assert {:error, "UNCONFIRMED"} =
                 AgentClient.credential(@action, params(@action), socket_path: path)

        assert_receive {:received, %{"action" => @action}}
        Task.await(server)
      end
    end

    test "#{action} reports an unanswered request as unconfirmed without retrying" do
      {path, server} =
        agent(fn _socket, _request ->
          receive do
            :finish -> :ok
          end
        end)

      assert {:error, "UNCONFIRMED"} =
               AgentClient.credential(@action, params(@action), socket_path: path, timeout: 50)

      assert_receive {:received, %{"action" => @action}}
      refute_received {:received, _}
      send(server.pid, :finish)
      Task.await(server)
    end

    test "#{action} preserves a confirmed rejection" do
      {path, server} =
        agent(fn socket, request ->
          :gen_tcp.send(socket, encode(request, %{status: "error", error: %{code: "FORBIDDEN"}}))
        end)

      assert {:error, "FORBIDDEN"} =
               AgentClient.credential(@action, params(@action), socket_path: path)

      Task.await(server)
    end
  end

  test "successful mutation replies retain their confirmed statuses" do
    for {action, statuses} <- [
          {"credential_put", ~w(created updated unchanged)},
          {"credential_delete", ~w(deleted disabled absent unchanged)}
        ],
        status <- statuses do
      {path, server} =
        agent(fn socket, request ->
          :gen_tcp.send(socket, encode(request, %{status: "ok", data: %{status: status}}))
        end)

      assert {:ok, %{"status" => ^status}} =
               AgentClient.credential(action, params(action), socket_path: path)

      Task.await(server)
    end
  end

  test "a lost read reply remains an availability error" do
    {path, server} = agent(fn _socket, _request -> :ok end)

    assert {:error, "Agent unavailable"} =
             AgentClient.credential("credential_get", params("credential_get"), socket_path: path)

    Task.await(server)
  end

  defp params("credential_put"), do: Map.put(params("credential_get"), "value", "test-only-value")

  defp params(_action),
    do: %{"namespace" => "generic", "service" => "transport-test", "account" => "user"}

  defp socket_path,
    do:
      Path.join(System.tmp_dir!(), "sh-cli-transport-#{System.unique_integer([:positive])}.sock")

  defp agent(reply) do
    owner = self()
    path = socket_path()

    {:ok, listener} =
      :gen_tcp.listen(0, [
        :binary,
        ifaddr: {:local, to_charlist(path)},
        packet: :line,
        active: false
      ])

    on_exit(fn ->
      :gen_tcp.close(listener)
      File.rm(path)
    end)

    server =
      Task.async(fn ->
        {:ok, socket} = :gen_tcp.accept(listener, 2_000)

        try do
          {:ok, line} = :gen_tcp.recv(socket, 0, 2_000)
          request = Jason.decode!(line)
          send(owner, {:received, request})
          reply.(socket, request)
        after
          :gen_tcp.close(socket)
          :gen_tcp.close(listener)
        end
      end)

    {path, server}
  end

  defp encode(request, response),
    do: Jason.encode!(Map.put(response, :request_id, request["request_id"])) <> "\n"
end
