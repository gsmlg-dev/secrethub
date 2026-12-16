defmodule SecretHub.Agent.CaddyHTTPAuthTest do
  @moduledoc false

  import ExUnit.Assertions

  # A real Caddy binary with our plugin, with no admin endpoint or outbound proxy.
  # The terminal response marks where a production handler would take over.
  def run(caddy, mode, socket, fun) do
    {:ok, listener} = :gen_tcp.listen(0, ip: {127, 0, 0, 1})
    {:ok, port} = :inet.port(listener)
    :ok = :gen_tcp.close(listener)
    root = Path.dirname(Path.dirname(socket))
    config = Path.join(root, "Caddyfile")

    File.write!(config, """
    {
      admin off
      persist_config off
      auto_https off
    }
    http://:#{port} {
      bind 127.0.0.1
      route {
        secrethub_http_auth {
          mode #{mode}
          socket "#{socket}"
        }
        respond 204
      }
    }
    """)

    process =
      Port.open({:spawn_executable, caddy}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: ["run", "--config", config, "--adapter", "caddyfile"],
        env: [{~c"XDG_DATA_HOME", to_charlist(root)}, {~c"XDG_CONFIG_HOME", to_charlist(root)}]
      ])

    try do
      wait_for_listener(process, port, 100)
      fun.(fn password -> request(port, mode, password) end)
    after
      with {:os_pid, pid} <- Port.info(process, :os_pid) do
        System.cmd("kill", ["-TERM", Integer.to_string(pid)], stderr_to_stdout: true)
      end
    end
  end

  defp wait_for_listener(_, _, 0), do: flunk("Caddy did not start")

  defp wait_for_listener(process, port, retries) do
    assert Port.info(process) != nil

    case :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 100) do
      {:ok, socket} ->
        :gen_tcp.close(socket)

      _ ->
        Process.sleep(25)
        wait_for_listener(process, port, retries - 1)
    end
  end

  defp request(port, mode, password) do
    {target, header} =
      case mode do
        "basic" -> {"GET /", "Authorization"}
        "proxy" -> {"CONNECT destination.test:443", "Proxy-Authorization"}
      end

    authorization =
      if password,
        do: [header, ": Basic ", Base.encode64("caddy-user:" <> password), "\r\n"],
        else: []

    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :line], 2000)

    try do
      :ok =
        :gen_tcp.send(socket, [
          target,
          " HTTP/1.1\r\nHost: destination.test:443\r\n",
          authorization,
          "Connection: close\r\n\r\n"
        ])

      {:ok, "HTTP/1.1 " <> <<code::binary-size(3), _::binary>>} = :gen_tcp.recv(socket, 0, 7000)
      String.to_integer(code)
    after
      :gen_tcp.close(socket)
    end
  end
end
