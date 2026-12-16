defmodule SecretHub.Agent.HostCredentials.HTTPAuth do
  @moduledoc """
  Compare-only HTTP authentication on fixed host-credential provider sockets.

  Each connection carries one JSON line and receives only `allow`, `deny` or
  `unavailable`. Passwords remain in this process. Core authorizes the socket's
  configured binding on every request; callers cannot select another binding.
  """

  alias SecretHub.Agent.HostCredentials.LocalAPI
  alias SecretHub.Shared.HostCredentials
  alias SecretHub.Shared.Kubernetes.StrictJSON

  @frame_limit 8192
  @iterations 600_000
  @dummy_salt <<0::128>>
  @dummy_key <<0::256>>

  def field?(field), do: field in ["http_basic", "http_proxy"]

  def mode("http_basic"), do: "basic"
  def mode("http_proxy"), do: "proxy"

  @doc "Generate a verifier for a password without retaining its plaintext."
  def hash_password(password) do
    if password?(password) do
      salt = :crypto.strong_rand_bytes(16)
      key = :crypto.pbkdf2_hmac(:sha256, password, salt, @iterations, 32)
      {:ok, "pbkdf2-sha256$600000$#{Base.encode64(salt)}$#{Base.encode64(key)}"}
    else
      {:error, :invalid_password}
    end
  end

  @doc false
  def serve(socket, entry_id, field, context) do
    request =
      with :ok <- :inet.setopts(socket, packet: :raw, buffer: @frame_limit),
           {:ok, frame} <- receive_frame(socket, "", System.monotonic_time(:millisecond) + 1000) do
        parse_request(frame, mode(field))
      else
        _ -> {:error, :invalid_request}
      end

    LocalAPI.authenticate_http(socket, entry_id, mode(field), request, context)
  end

  # The line packet decoder closes oversized sockets before a denial can be
  # written. Read bounded chunks instead, with one deadline for the whole line.
  defp receive_frame(socket, accumulated, deadline) do
    timeout = max(deadline - System.monotonic_time(:millisecond), 0)

    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, bytes} when byte_size(accumulated) + byte_size(bytes) <= @frame_limit ->
        frame = accumulated <> bytes

        if :binary.match(bytes, "\n") == :nomatch,
          do: receive_frame(socket, frame, deadline),
          else: {:ok, frame}

      _ ->
        {:error, :invalid_request}
    end
  end

  @doc false
  def parse_request(frame, mode) when is_binary(frame) and byte_size(frame) <= @frame_limit do
    with true <- String.ends_with?(frame, "\n"),
         {:ok, request} <- StrictJSON.decode(frame, @frame_limit),
         %{"version" => 1, "mode" => ^mode, "username" => username, "password" => password}
         when map_size(request) == 4 <- request,
         true <- mode in ["basic", "proxy"] and username?(username) and password?(password) do
      {:ok, request}
    else
      _ -> {:error, :invalid_request}
    end
  end

  def parse_request(_, _), do: {:error, :invalid_request}

  @doc false
  def verify(value, %{"mode" => mode, "username" => username, "password" => password}) do
    with true <- username?(username) and password?(password),
         {:ok, %{"version" => 1, "mode" => ^mode, "users" => users} = document}
         when map_size(document) == 3 and is_map(users) and map_size(users) in 1..64 <-
           StrictJSON.decode(value, HostCredentials.max_value_bytes()),
         true <- mode in ["basic", "proxy"],
         {:ok, verifiers} <- verifiers(users) do
      {salt, expected} = Map.get(verifiers, username, {@dummy_salt, @dummy_key})
      actual = :crypto.pbkdf2_hmac(:sha256, password, salt, @iterations, 32)

      if :crypto.hash_equals(actual, expected) and Map.has_key?(users, username),
        do: :allow,
        else: :deny
    else
      _ -> :unavailable
    end
  end

  def verify(_, _), do: :unavailable

  defp verifiers(users) do
    Enum.reduce_while(users, {:ok, %{}}, fn {username, encoded}, {:ok, acc} ->
      with true <- username?(username),
           {:ok, parsed} <- verifier(encoded) do
        {:cont, {:ok, Map.put(acc, username, parsed)}}
      else
        _ -> {:halt, {:error, :invalid_verifier}}
      end
    end)
  end

  defp verifier(encoded) when is_binary(encoded) and byte_size(encoded) <= 128 do
    with ["pbkdf2-sha256", "600000", salt64, key64] <- String.split(encoded, "$"),
         {:ok, salt} when byte_size(salt) == 16 <- Base.decode64(salt64),
         {:ok, key} when byte_size(key) == 32 <- Base.decode64(key64),
         true <- Base.encode64(salt) == salt64 and Base.encode64(key) == key64 do
      {:ok, {salt, key}}
    else
      _ -> {:error, :invalid_verifier}
    end
  end

  defp verifier(_), do: {:error, :invalid_verifier}

  @doc false
  def username?(value), do: text?(value, 128) and not String.contains?(value, ":")
  defp password?(value), do: text?(value, 1024)

  defp text?(value, limit)
       when is_binary(value) and byte_size(value) >= 1 and byte_size(value) <= limit,
       do: String.valid?(value) and not Regex.match?(~r/[\x00-\x1f\x7f]/, value)

  defp text?(_, _), do: false
end
