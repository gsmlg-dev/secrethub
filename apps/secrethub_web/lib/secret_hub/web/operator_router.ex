defmodule SecretHub.Web.OperatorRouter do
  @moduledoc """
  Exact-match GET surface for a separate Caddy mTLS site.

  Only the transport peer and a dedicated proxy credential establish the
  forwarding boundary. Neither a client-supplied fingerprint nor any normal
  management or machine credential is sufficient to access this listener.
  """

  @behaviour Plug

  import Plug.Conn

  alias SecretHub.Core.Audit
  alias SecretHub.Core.Operator.Devices
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Web.OperatorEndpoint
  alias SecretHub.Web.Plugs.RateLimiter

  @routes %{
    "/operator/v1/bootstrap" => :bootstrap,
    "/operator/v1/status" => :status
  }
  @limit [scope: :operator_read, max_requests: 60, window_ms: 60_000]

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(conn, _opts) do
    now = DateTime.utc_now()
    server_time = now |> DateTime.truncate(:second) |> DateTime.to_iso8601()
    meta = %{request_trace_id: Ecto.UUID.generate(), server_time: server_time}

    with {:ok, action} <- route(conn),
         {:ok, config} <- trusted_proxy(conn),
         {:ok, device} <- device(conn, config, now),
         :ok <- RateLimiter.check_identity(device.device_id, @limit),
         {:ok, data} <- project(action, device, config),
         :ok <- audit(action, device, meta.request_trace_id) do
      data = Map.put(data, :server_time, meta.server_time)
      respond(conn, 200, Map.put(meta, :data, data))
    else
      {:error, :not_found} ->
        error(conn, meta, 404, :not_found)

      {:error, :forbidden} ->
        error(conn, meta, 403, :forbidden)

      {:error, :rate_limited, seconds} ->
        conn
        |> put_resp_header("retry-after", Integer.to_string(seconds))
        |> error(meta, 429, :rate_limited)

      {:error, :audit_unavailable} ->
        error(conn, meta, 503, :audit_unavailable)

      {:error, _} ->
        error(conn, meta, 503, :core_unavailable)
    end
  end

  defp route(%{method: "GET", request_path: path, query_string: ""} = conn)
       when is_map_key(@routes, path) do
    if get_req_header(conn, "transfer-encoding") == [] and
         get_req_header(conn, "content-length") in [[], ["0"]] do
      {:ok, Map.fetch!(@routes, path)}
    else
      {:error, :not_found}
    end
  end

  defp route(_), do: {:error, :not_found}

  defp trusted_proxy(%{remote_ip: {127, 0, 0, 1}} = conn) do
    with %{origin: origin, proxy_token_hash: expected} = config <-
           OperatorEndpoint.config(:operator),
         true <- get_req_header(conn, "origin") in [[], [origin]],
         [token] when byte_size(token) == 64 <- get_req_header(conn, "x-sh-operator-proxy"),
         true <- Plug.Crypto.secure_compare(:crypto.hash(:sha256, token), expected) do
      {:ok, config}
    else
      _ -> {:error, :forbidden}
    end
  end

  defp trusted_proxy(_), do: {:error, :forbidden}

  defp device(conn, config, now) do
    case get_req_header(conn, "x-sh-verified-leaf") do
      [leaf] -> Devices.lookup(config.devices_file, config.environment_id, leaf, now)
      _ -> {:error, :forbidden}
    end
  end

  defp project(:bootstrap, device, config) do
    {:ok,
     %{
       protocol_min: 1,
       protocol_max: 1,
       environment_id: config.environment_id,
       device_id: device.device_id,
       device_version: device.device_version,
       capabilities: ["status.read"],
       features: ["status"]
     }}
  end

  defp project(:status, _device, config) do
    fields = ~w(state initialized sealed progress threshold total_shares recovery_required)a

    data =
      SealState.status()
      |> Map.take(fields)
      |> Map.merge(Map.take(config, [:environment_id, :node_ref, :vault_ref]))

    {:ok, data}
  catch
    :exit, _ -> {:error, :core_unavailable}
  end

  defp audit(action, device, trace_id) do
    case Audit.log_event(%{
           event_type: "operator.#{action}",
           hash_version: 2,
           actor_type: "operator_device",
           actor_id: device.device_id,
           access_granted: true,
           correlation_id: trace_id,
           event_data: %{"request_trace_id" => trace_id}
         }) do
      {:ok, _} -> :ok
      _ -> {:error, :audit_unavailable}
    end
  rescue
    _ -> {:error, :audit_unavailable}
  catch
    :exit, _ -> {:error, :audit_unavailable}
  end

  defp error(conn, meta, status, code) do
    error = %{code: code, retryable: status in [429, 503]}
    respond(conn, status, Map.put(meta, :error, error))
  end

  defp respond(conn, status, body) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(status, Jason.encode!(body))
  end
end
