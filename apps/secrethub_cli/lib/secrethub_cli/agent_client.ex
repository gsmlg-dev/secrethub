defmodule SecretHub.CLI.AgentClient do
  @moduledoc "Client for local Agent secret reads and optional application auth-v2."
  @timeout 5_000
  # Credential requests include a live Core decision; allow the Agent's own
  # request deadline to elapse before the client gives up.
  @credential_timeout 15_000
  @default_socket_path "/var/run/secrethub/agent.sock"

  @doc "Returns the Agent socket selected by the environment or the standard default."
  def default_socket_path do
    System.get_env("SECRET_HUB_AGENT_SOCKET_PATH", @default_socket_path)
  end

  def get_secret(path, opts) do
    timeout = Keyword.get(opts, :timeout, @timeout)

    with {:ok, authentication} <- authentication_material(opts) do
      with_connection(
        opts,
        "Agent connection or key material unavailable",
        &read_secret(&1, authentication, path, timeout)
      )
    end
  end

  defp read_secret(socket, authentication, path, timeout) do
    with :ok <- authenticate_if_requested(socket, authentication, timeout),
         {:ok, data} <- request(socket, "get_secret", %{path: path}, timeout) do
      {:ok, normalize_secret(data)}
    end
  end

  @credential_actions ~w(credential_get credential_put credential_delete credential_list)
  @credential_mutations ~w(credential_put credential_delete)

  @doc """
  Sends one Agent-scoped host credential action over the selected local socket.
  Returns `{:ok, data}`, `{:error, code}` for an Agent error code, or
  `{:error, "Agent unavailable"}` before dispatch. A mutation without a valid,
  correlated reply returns `UNCONFIRMED`: it may have committed. No retry or
  fallback to another transport is attempted.
  """
  def credential(action, params, opts \\ []) when action in @credential_actions do
    timeout = Keyword.get(opts, :timeout, @credential_timeout)
    with_connection(opts, "Agent unavailable", &request(&1, action, params, timeout))
  end

  defp with_connection(opts, unavailable, fun) do
    timeout = Keyword.get(opts, :timeout, @timeout)
    opts = Keyword.put_new_lazy(opts, :socket_path, &default_socket_path/0)

    with {:ok, socket_path} <- required(opts, :socket_path, "agent socket path"),
         {:ok, socket} <-
           :gen_tcp.connect(
             {:local, to_charlist(socket_path)},
             0,
             # A receive buffer below the frame limit would split long lines.
             [:binary, packet: :line, packet_size: 65_536, buffer: 65_536, active: false],
             timeout
           ) do
      try do
        fun.(socket)
      after
        :gen_tcp.close(socket)
      end
    else
      {:error, reason} when is_binary(reason) -> {:error, reason}
      _ -> {:error, unavailable}
    end
  end

  defp authentication_material(opts) do
    if Keyword.has_key?(opts, :certificate_path) or Keyword.has_key?(opts, :private_key_path) do
      with {:ok, certificate_path} <- required(opts, :certificate_path, "agent certificate"),
           {:ok, key_path} <- required(opts, :private_key_path, "agent private key"),
           {:ok, pem} <- File.read(certificate_path),
           {:ok, private_pem} <- File.read(key_path),
           {:ok, key} <- decode_private_key(private_pem) do
        {:ok, {pem, key}}
      end
    else
      {:ok, :local}
    end
  end

  defp authenticate_if_requested(_socket, :local, _timeout), do: :ok

  defp authenticate_if_requested(socket, {pem, key}, timeout),
    do: authenticate(socket, pem, key, timeout)

  defp authenticate(socket, pem, key, timeout) do
    with {:ok, data} <-
           request(
             socket,
             "authenticate",
             %{auth_version: 2, certificate: Base.encode64(pem)},
             timeout
           ),
         {:ok, transcript, public_key} <- challenge_transcript(data, pem, key),
         signature <-
           :public_key.sign(
             transcript,
             :sha256,
             key,
             signature_options(data["signature_algorithm"])
           ),
         true <-
           :public_key.verify(
             transcript,
             :sha256,
             signature,
             public_key,
             signature_options(data["signature_algorithm"])
           ),
         {:ok, %{"authenticated" => true, "auth_version" => 2}} <-
           request(
             socket,
             "authenticate_proof",
             Map.take(data, [
               "auth_version",
               "connection_id",
               "challenge_id",
               "signature_algorithm"
             ])
             |> Map.put("signature", Base.encode64(signature)),
             timeout
           ) do
      :ok
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, "PROOF_FAILED"}
    end
  rescue
    _ -> {:error, "PROOF_FAILED"}
  end

  defp challenge_transcript(data, pem, key) do
    with 2 <- data["auth_version"],
         algorithm when algorithm in ["rsa-pss-sha256", "ecdsa-sha256"] <-
           data["signature_algorithm"],
         true <- algorithm == key_algorithm(key),
         [{:Certificate, der, :not_encrypted}] <- :public_key.pem_decode(pem),
         fingerprint <- :crypto.hash(:sha256, der),
         true <- data["certificate_fingerprint"] == Base.encode16(fingerprint, case: :lower),
         {:ok, <<_::256>> = nonce} <- Base.decode64(data["challenge"]),
         {:ok, expiry, 0} <- DateTime.from_iso8601(data["expires_at"]),
         true <- DateTime.diff(expiry, DateTime.utc_now(), :second) in 0..30,
         true <-
           Enum.all?(["agent_id", "connection_id", "challenge_id"], fn field ->
             is_binary(data[field]) and byte_size(data[field]) in 1..255
           end) do
      fields = [
        "secrethub-uds-auth",
        <<2>>,
        algorithm,
        data["agent_id"],
        data["connection_id"],
        data["challenge_id"],
        nonce,
        fingerprint,
        "authenticate"
      ]

      transcript =
        IO.iodata_to_binary(
          Enum.map(fields, fn bytes -> <<byte_size(bytes)::unsigned-big-32, bytes::binary>> end)
        )

      {:OTPCertificate, tbs, _, _} = :public_key.pkix_decode_cert(der, :otp)
      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _, parameters}, public_key} = elem(tbs, 7)

      public_key =
        case public_key do
          {:RSAPublicKey, _, _} -> public_key
          _ -> {public_key, parameters}
        end

      {:ok, transcript, public_key}
    else
      _ -> {:error, "PROOF_FAILED"}
    end
  end

  defp decode_private_key(pem) do
    case :public_key.pem_decode(pem) do
      [entry] -> {:ok, :public_key.pem_entry_decode(entry)}
      _ -> {:error, "Invalid agent private key"}
    end
  rescue
    _ -> {:error, "Invalid agent private key"}
  end

  defp key_algorithm(key) when elem(key, 0) == :RSAPrivateKey, do: "rsa-pss-sha256"
  defp key_algorithm(key) when elem(key, 0) == :ECPrivateKey, do: "ecdsa-sha256"
  defp key_algorithm(_), do: nil

  defp signature_options("rsa-pss-sha256"),
    do: [rsa_padding: :rsa_pkcs1_pss_padding, rsa_pss_saltlen: 32, rsa_mgf1_md: :sha256]

  defp signature_options("ecdsa-sha256"), do: []

  defp required(opts, key, name) do
    case Keyword.get(opts, key) do
      value when is_binary(value) and value != "" -> {:ok, value}
      _ -> {:error, "Missing required #{name}"}
    end
  end

  defp request(socket, action, params, timeout) do
    id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)

    with :ok <-
           :gen_tcp.send(
             socket,
             Jason.encode!(%{request_id: id, action: action, params: params}) <> "\n"
           ),
         {:ok, line} <- :gen_tcp.recv(socket, 0, timeout),
         {:ok, %{"request_id" => ^id} = response} <- Jason.decode(line) do
      decode_reply(action, response)
    else
      # Even a send error can follow a partial send. Once sending is attempted,
      # an absent or invalid reply cannot establish that a mutation failed.
      _ -> missing_reply(action, "Agent unavailable")
    end
  end

  defp decode_reply(action, %{"status" => "ok", "data" => data}) when is_map(data) do
    if valid_result?(action, data),
      do: {:ok, data},
      else: missing_reply(action, "Invalid Agent response")
  end

  defp decode_reply(_action, %{"status" => "error", "error" => %{"code" => code}})
       when is_binary(code) and code != "",
       do: {:error, code}

  defp decode_reply(action, _), do: missing_reply(action, "Invalid Agent response")

  defp valid_result?("credential_put", data),
    do: data["status"] in ~w(created updated unchanged)

  defp valid_result?("credential_delete", data),
    do: data["status"] in ~w(deleted disabled absent unchanged)

  defp valid_result?(_action, _data), do: true

  defp missing_reply(action, _reason) when action in @credential_mutations,
    do: {:error, "UNCONFIRMED"}

  defp missing_reply(_action, reason), do: {:error, reason}

  defp normalize_secret(%{"value" => value}) when is_map(value), do: value
  defp normalize_secret(%{"value" => value}), do: %{"value" => value}
  defp normalize_secret(data), do: data
end
