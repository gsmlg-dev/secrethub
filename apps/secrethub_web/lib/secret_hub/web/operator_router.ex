defmodule SecretHub.Web.OperatorRouter do
  @moduledoc """
  Fixed operator routes for a separate Caddy mTLS site.

  Only the transport peer and a dedicated proxy credential establish the
  forwarding boundary. Neither a client-supplied fingerprint nor any normal
  management or machine credential is sufficient to access this listener.
  """

  @behaviour Plug

  import Plug.Conn

  alias SecretHub.Core.Audit
  alias SecretHub.Core.Operator.{Authorizations, Device, Devices, Enrollment, Push}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Web.{OperatorEndpoint, OperatorTransactions}
  alias SecretHub.Web.Plugs.RateLimiter

  @routes %{
    "/operator/v1/bootstrap" => :bootstrap,
    "/operator/v1/status" => :status,
    "/operator/v1/push" => :push
  }
  @security %{"devices" => "device", "certificates" => "certificate", "audit" => "audit"}
  @limit [scope: :operator_read, max_requests: 60, window_ms: 60_000]

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(conn, _opts) do
    started = System.monotonic_time()
    response = serve(conn)

    if conn.method == "POST" and conn.request_path == "/operator/v1/decisions" do
      :telemetry.execute(
        [:secrethub, :operator, :decision],
        %{count: 1, duration: System.monotonic_time() - started},
        %{status: response.status}
      )
    end

    response
  end

  defp serve(conn) do
    now = DateTime.utc_now()
    server_time = now |> DateTime.truncate(:second) |> DateTime.to_iso8601()
    meta = %{request_trace_id: Ecto.UUID.generate(), server_time: server_time}

    with {:ok, action} <- route(conn),
         {:ok, config} <- trusted_proxy(conn),
         {:ok, device} <- device(conn, config, now),
         :ok <- RateLimiter.check_identity(identity(device), @limit),
         {:ok, conn, data} <- dispatch(action, conn, device, config, meta) do
      meta =
        if action == :challenge,
          do: %{meta | server_time: DateTime.to_iso8601(DateTime.utc_now(:second))},
          else: meta

      respond(conn, 200, Map.put(meta, :data, data))
    else
      {:error, :rate_limited, seconds} ->
        conn
        |> put_resp_header("retry-after", Integer.to_string(seconds))
        |> error(meta, 429, :rate_limited)

      {:error, code, %Plug.Conn{} = read} ->
        error(read, meta, status(code), code)

      {:error, :registry_unavailable} ->
        error(conn, meta, 503, :core_unavailable)

      {:error, code} ->
        error(conn, meta, status(code), code)
    end
  rescue
    _ -> unavailable(conn)
  catch
    :exit, _ -> unavailable(conn)
  end

  defp identity(%Device{id: id}), do: id
  defp identity(%{device_id: id}), do: id

  defp unavailable(conn) do
    meta = %{
      request_trace_id: Ecto.UUID.generate(),
      server_time: DateTime.to_iso8601(DateTime.utc_now(:second))
    }

    error(conn, meta, 503, :core_unavailable)
  end

  defp status(:not_found), do: 404
  defp status(:too_large), do: 413
  defp status(:preview_unavailable), do: 422
  defp status(:vault_sealed), do: 423
  defp status(:expired), do: 410
  defp status(:invalid_request), do: 400
  defp status(code) when code in [:forbidden, :invalid_proof, :csrf_invalid], do: 403
  defp status(code) when code in [:conflict, :operation_mismatch, :stale_revision], do: 409
  defp status(_), do: 503

  defp route(%{method: "POST", request_path: "/operator/v1/challenges", query_string: ""}),
    do: {:ok, :challenge}

  defp route(%{method: "POST", request_path: "/operator/v1/decisions", query_string: ""}),
    do: {:ok, :decision}

  defp route(
         %{method: "GET", request_path: "/operator/v1/operations/" <> id, query_string: ""} = conn
       )
       when byte_size(id) == 36 do
    if get_req_header(conn, "transfer-encoding") == [] and
         get_req_header(conn, "content-length") in [[], ["0"]],
       do: {:ok, {:receipt, id}},
       else: {:error, :not_found}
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

  defp route(%{method: "GET", request_path: "/operator/v1/" <> path, query_string: q} = conn) do
    if get_req_header(conn, "transfer-encoding") == [] and
         get_req_header(conn, "content-length") in [[], ["0"]] do
      access_route(String.split(path, "/"), q)
    else
      {:error, :not_found}
    end
  end

  defp route(_), do: {:error, :not_found}

  defp access_route([section], query) when section in ~w(requests access roles) do
    case Regex.run(~r/\Akind=(cli|agent|ssh)(?:&cursor=([A-Za-z0-9_-]{1,2048}))?\z/, query) do
      [_, kind] -> {:ok, {:business, {section, kind, nil, nil}}}
      [_, kind, cursor] -> {:ok, {:business, {section, kind, nil, cursor}}}
      _ -> {:error, :not_found}
    end
  end

  defp access_route([section, kind, id], "")
       when section in ~w(requests access roles) and kind in ~w(cli agent ssh) do
    if Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/, id),
      do: {:ok, {:business, {section, kind, id, nil}}},
      else: {:error, :not_found}
  end

  defp access_route([section], query) when is_map_key(@security, section) do
    case query do
      "" ->
        {:ok, {:business, {section, @security[section], nil, nil}}}

      "cursor=" <> cursor ->
        if Regex.match?(~r/\A[A-Za-z0-9_-]{1,2048}\z/, cursor),
          do: {:ok, {:business, {section, @security[section], nil, cursor}}},
          else: {:error, :not_found}

      _ ->
        {:error, :not_found}
    end
  end

  defp access_route([section, id], "")
       when is_map_key(@security, section) and byte_size(id) == 36 do
    {:ok, {:business, {section, @security[section], id, nil}}}
  end

  defp access_route(_, _), do: {:error, :not_found}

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
      [leaf] when byte_size(leaf) == 64 -> lookup(config, leaf, now)
      _ -> {:error, :forbidden}
    end
  end

  defp lookup(%{transactions: true} = config, leaf, now) do
    case Enrollment.lookup(config, leaf) do
      :absent -> Devices.lookup(config.devices_file, config.environment_id, leaf, now)
      result -> result
    end
  end

  defp lookup(config, leaf, now),
    do: Devices.lookup(config.devices_file, config.environment_id, leaf, now)

  defp dispatch({:business, {section, _, _, _} = spec}, conn, %Device{} = d, config, meta) do
    with {:ok, data} <- Authorizations.read(config, d, spec),
         :ok <- audit(section, d.id, meta.request_trace_id) do
      {:ok, conn, data}
    end
  end

  defp dispatch(:push, conn, %Device{} = d, config, meta) do
    with {:ok, data} <- Push.status(config, d),
         :ok <- audit(:push, d.id, meta.request_trace_id) do
      {:ok, conn, data}
    end
  end

  defp dispatch(:status, _, %Device{state: "pending"}, _, _), do: {:error, :forbidden}

  defp dispatch(action, conn, d, c, meta) when action in [:bootstrap, :status] do
    with {:ok, conn, data} <- read(action, conn, d, c),
         :ok <- audit(action, identity(d), meta.request_trace_id) do
      {:ok, conn, Map.put(data, :server_time, meta.server_time)}
    end
  end

  defp dispatch(action, conn, d, c, _), do: OperatorTransactions.run(conn, c, d, action)

  defp read(:bootstrap, conn, %Device{} = d, c), do: OperatorTransactions.bootstrap(conn, c, d)

  defp read(:status, conn, %Device{} = d, c) do
    s = SealState.operator_status(d.id)
    active = c.vault_enabled and s.node_ref == c.node_ref and "vault.contribute" in d.capabilities

    data =
      s
      |> Map.take(
        ~w(state initialized sealed progress threshold total_shares recovery_required epoch revision)a
      )
      |> Map.merge(Map.take(c, [:environment_id, :node_ref, :vault_ref]))
      |> Map.put(:share_generation, if(active, do: s.share_generation))

    # V1 parsers require an exact key set. Opt in only on a managed status
    # read. No query parameter or header can select a different device.
    case get_req_header(conn, "x-secrethub-status") do
      ["2"] ->
        {:ok, conn,
         Map.merge(data, %{
           contributed:
             active and is_binary(s.share_generation) and s.progress > 0 and s.contributed,
           certificate_expires_at: DateTime.to_iso8601(d.not_after)
         })}

      [] ->
        {:ok, conn, data}

      _ ->
        {:error, :invalid_request}
    end
  end

  defp read(action, conn, d, c) do
    with {:ok, data} <- project(action, d, c), do: {:ok, conn, data}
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

  defp audit(action, device_id, trace_id) do
    case Audit.log_event(%{
           event_type: "operator.#{action}",
           hash_version: 2,
           actor_type: "operator_device",
           actor_id: device_id,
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
