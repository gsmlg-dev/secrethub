defmodule SecretHub.Agent.Caddy.Source do
  @moduledoc false

  alias SecretHub.Shared.HostCredentials

  def fetch(config, entry_id) do
    with {:ok, _} <- HostCredentials.validate("credential_get", %{"entry_id" => entry_id}),
         {:ok, socket} <-
           :gen_tcp.connect(
             {:local, to_charlist(config.socket_path)},
             0,
             [:binary, packet: :line, packet_size: 65_536, buffer: 65_536, active: false],
             config.timeout_ms
           ) do
      try do
        request(socket, entry_id, config.timeout_ms)
      after
        :gen_tcp.close(socket)
      end
    else
      {:error, reason} when reason in [:eacces, :eperm] -> {:error, :source_denied}
      _ -> {:error, :source_unavailable}
    end
  end

  defp request(socket, entry_id, timeout) do
    id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)

    message =
      Jason.encode!(%{request_id: id, action: "credential_get", params: %{entry_id: entry_id}})

    with :ok <- :gen_tcp.send(socket, message <> "\n"),
         {:ok, line} <- :gen_tcp.recv(socket, 0, timeout) do
      case Jason.decode(line) do
        {:ok, %{"request_id" => ^id} = response} -> response(response)
        _ -> {:error, :invalid_source_response}
      end
    else
      _ -> {:error, :source_unavailable}
    end
  end

  defp response(%{"status" => "ok", "data" => %{"value" => value}}) when is_binary(value) do
    if byte_size(value) <= HostCredentials.max_value_bytes(),
      do: {:ok, value},
      else: {:error, :invalid_certificate_material}
  end

  defp response(%{"status" => "error", "error" => %{"code" => code}})
       when code in [
              "CORE_UNAVAILABLE",
              "AGENT_UNAVAILABLE",
              "TIMEOUT",
              "UNAVAILABLE",
              "VAULT_SEALED",
              "BUSY",
              "AUDIT_UNAVAILABLE"
            ],
       do: {:error, :source_unavailable}

  defp response(%{"status" => "error"}), do: {:error, :source_denied}
  defp response(_), do: {:error, :invalid_source_response}
end
