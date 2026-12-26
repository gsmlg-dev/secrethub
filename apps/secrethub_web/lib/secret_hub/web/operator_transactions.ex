defmodule SecretHub.Web.OperatorTransactions do
  @moduledoc "CSRF-bound mobile commands. Raw inputs never enter Phoenix params."
  import Plug.Conn
  alias SecretHub.Core.Operator.{Device, Operations, Proof}
  alias SecretHub.Shared.Kubernetes.StrictJSON

  @cookie "__Host-sh_operator"
  @salt "operator/csrf/v1"

  def bootstrap(conn, config, d) do
    token = Proof.url(:crypto.strong_rand_bytes(32))

    cookie =
      Plug.Crypto.encrypt(config.session_key, @salt, {scope(config, d), token}, max_age: 300)

    conn =
      put_resp_cookie(conn, @cookie, cookie,
        secure: true,
        http_only: true,
        path: "/",
        same_site: "Strict",
        max_age: 300
      )

    data = %{
      protocol_min: 1,
      protocol_max: 1,
      device_id: d.id,
      device_version: d.device_version,
      environment_id: d.environment_id,
      capabilities: d.capabilities,
      features: ["status", "transactions"],
      pair_id: d.pair_id,
      key_id: d.key_id,
      leaf_sha256: d.leaf_sha256,
      device_state: d.state,
      csrf_token: token
    }

    {:ok, conn, data}
  end

  defp scope(c, d), do: {c.origin, d.id, d.device_version, d.leaf_sha256, d.environment_id}

  def run(conn, _config, %Device{} = d, {:receipt, id}) do
    with {:ok, data} <- Operations.get(d, id), do: {:ok, conn, data}
  end

  def run(conn, config, %Device{} = d, action) when action in [:challenge, :decision] do
    with :ok <- csrf(conn, config, d),
         {:ok, bytes, consumed} <- input(conn) do
      dispatch(consumed, action, config, d, bytes)
    end
  end

  def run(_, _, _, _), do: {:error, :not_found}

  # After reading the body always use the updated adapter state, even
  # for decoding errors and store failures on a reused upstream connection.
  defp dispatch(consumed, action, config, device, bytes) do
    with {:ok, params} when is_map(params) <- StrictJSON.decode(bytes),
         {:ok, data} <- apply_action(action, config, device, params) do
      {:ok, consumed, data}
    else
      {:error, :invalid_json} -> {:error, :invalid_request, consumed}
      {:error, code} -> {:error, code, consumed}
      _ -> {:error, :invalid_request, consumed}
    end
  rescue
    _ -> {:error, :core_unavailable, consumed}
  catch
    :exit, _ -> {:error, :core_unavailable, consumed}
  end

  defp apply_action(:challenge, c, d, p), do: Operations.challenge(c, d, p)
  defp apply_action(:decision, c, d, p), do: Operations.decide(c, d, p)

  defp csrf(conn, config, d) do
    expected = scope(config, d)

    with [token] when byte_size(token) == 43 <- get_req_header(conn, "x-csrf-token"),
         cookie when is_binary(cookie) <- fetch_cookies(conn).req_cookies[@cookie],
         {:ok, {^expected, ^token}} <-
           Plug.Crypto.decrypt(config.session_key, @salt, cookie, max_age: 300) do
      :ok
    else
      _ -> {:error, :csrf_invalid}
    end
  end

  defp input(conn) do
    with [content] <- get_req_header(conn, "content-type"),
         true <-
           String.downcase(content) in ["application/json", "application/json; charset=utf-8"],
         [] <- get_req_header(conn, "content-encoding"),
         {:ok, bytes, read} when byte_size(bytes) <= 131_072 <-
           read_body(conn, length: 131_072, read_length: 16_384, read_timeout: 5000) do
      {:ok, bytes, read}
    else
      {:more, _, read} -> {:error, :too_large, read}
      _ -> {:error, :invalid_request}
    end
  end
end
