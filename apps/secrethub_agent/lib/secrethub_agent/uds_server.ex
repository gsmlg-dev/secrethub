defmodule SecretHub.Agent.UDSServer do
  @moduledoc "Owner-only newline UDS with Agent-scoped local reads or explicit application private-key proof."
  use GenServer
  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.{Cache, CertVerifier, Connection, IdentityStore, UDSAuth}
  alias SecretHub.Agent.HostCredentials.{LocalAPI, Provider, Timings}
  alias SecretHub.Shared.AccessAudit.{Event, Telemetry}

  @frame_limit 65_536
  @credential_actions ~w(credential_get credential_put credential_delete credential_list)
  @secret_write_actions ~w(secret_put secret_delete)
  @agent_scope_actions @credential_actions ++ @secret_write_actions
  @max_in_flight_per_connection 8

  def start_link(opts \\ []), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  def get_stats, do: GenServer.call(__MODULE__, :get_stats)
  def shutdown, do: GenServer.call(__MODULE__, :shutdown)

  @doc "Current Agent identity and host credential capability for other local endpoints."
  def runtime_context(server \\ __MODULE__) do
    GenServer.call(server, :runtime_context, 5_000)
  catch
    :exit, _ -> {:error, :unavailable}
  end

  def configure_runtime(agent_id, floor, capabilities \\ []),
    do: GenServer.call(__MODULE__, {:configure_runtime, agent_id, floor, capabilities})

  @impl true
  def init(opts) do
    path = Keyword.get(opts, :socket_path, "/var/run/secrethub/agent.sock")
    File.mkdir_p!(Path.dirname(path))
    File.rm(path)

    with {:ok, listener} <-
           :gen_tcp.listen(0, [
             :binary,
             ifaddr: {:local, to_charlist(path)},
             packet: :line,
             packet_size: @frame_limit,
             active: false,
             reuseaddr: true
           ]),
         :ok <- File.chmod(path, 0o600) do
      {agent_id, floor} = persisted_runtime(Keyword.get(opts, :state_dir))
      GenServer.cast(Connection, {:sync_uds_runtime, self()})
      server = self()
      acceptor = spawn_link(fn -> accept(listener, server) end)

      {:ok,
       %{
         socket_path: path,
         listener: listener,
         acceptor: acceptor,
         timings:
           if(System.get_env("SECRET_HUB_AGENT_CREDENTIAL_TIMINGS") == "1", do: Timings.new()),
         agent_id: agent_id,
         minimum_uds_auth_version: floor,
         local_socket_read_capable: false,
         host_credentials_capable: false,
         secret_write_capable: false,
         credential_tasks:
           Keyword.get(opts, :credential_tasks, SecretHub.Agent.HostCredentials.Tasks),
         connections: %{},
         max_connections: Keyword.get(opts, :max_connections, 100),
         connection_timeout: Keyword.get(opts, :connection_timeout, 30_000),
         request_timeout: Keyword.get(opts, :request_timeout, 10_000),
         stats: %{
           total_connections: 0,
           active_connections: 0,
           total_requests: 0,
           failed_requests: 0,
           auth_failures: 0,
           auth_successes: 0
         }
       }}
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call(:get_stats, _from, state), do: {:reply, {:ok, state.stats}, state}

  def handle_call(:runtime_context, _from, state) do
    reply =
      if is_binary(state.agent_id) and state.host_credentials_capable,
        do: {:ok, %{agent_id: state.agent_id, timeout: state.request_timeout}},
        else: {:error, :unavailable}

    {:reply, reply, state}
  end

  def handle_call({:accepted, socket}, {pid, _}, %{acceptor: pid} = state) do
    if map_size(state.connections) < state.max_connections and
         :inet.setopts(socket, active: :once, packet: :line, packet_size: @frame_limit) == :ok do
      connection = %{
        connection_id: Ecto.UUID.generate(),
        auth_state: :unauthenticated,
        auth_version: 0,
        principal: nil,
        local_agent_id: nil,
        in_flight: 0,
        challenge: nil,
        attempts: 0,
        timer:
          Process.send_after(self(), {:authentication_timeout, socket}, state.connection_timeout)
      }

      state =
        state
        |> put_in([:connections, socket], connection)
        |> count(:total_connections)
        |> count(:active_connections)

      {:reply, :ok, state}
    else
      :gen_tcp.close(socket)
      {:reply, :ok, state}
    end
  end

  def handle_call(:shutdown, _from, state), do: {:stop, :normal, :ok, state}

  def handle_call({:configure_runtime, agent_id, floor, capabilities}, _from, state)
      when is_binary(agent_id) and floor in [1, 2] and is_list(capabilities) do
    {:reply, :ok, apply_runtime(state, agent_id, floor, capabilities)}
  end

  # Only this linked process waits for new clients. A synchronous hand-off
  # bounds the queue to one passive socket, even if the server is saturated.
  # The server owns the listener and all admitted sockets, including on crash.
  defp accept(listener, server) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        case :gen_tcp.controlling_process(socket, server) do
          :ok -> GenServer.call(server, {:accepted, socket}, :infinity)
          {:error, _} -> :gen_tcp.close(socket)
        end

        accept(listener, server)

      {:error, :closed} ->
        :ok

      {:error, _} ->
        Process.sleep(100)
        accept(listener, server)
    end
  end

  defp apply_runtime(state, agent_id, floor, capabilities) do
    floor = max(floor, state.minimum_uds_auth_version)
    local? = "local_socket_read_v1" in capabilities

    state = %{
      state
      | agent_id: agent_id,
        minimum_uds_auth_version: floor,
        local_socket_read_capable: local?,
        host_credentials_capable: "host_credentials_v1" in capabilities,
        secret_write_capable: "secret_write_v1" in capabilities
    }

    Enum.reduce(state.connections, state, fn {socket, connection}, acc ->
      if (connection.auth_version < floor and connection.auth_state == :authenticated) or
           (connection.auth_state == :local and
              ((not local? and not state.host_credentials_capable and
                  not state.secret_write_capable) or
                 connection.local_agent_id != agent_id)),
         do: close_connection(acc, socket),
         else: acc
    end)
  end

  @impl true
  def handle_info({:configure_runtime, agent_id, floor, capabilities}, state)
      when is_binary(agent_id) and floor in [1, 2] and is_list(capabilities) do
    {:noreply, apply_runtime(state, agent_id, floor, capabilities)}
  end

  def handle_info({:tcp, socket, frame}, state) do
    state = handle_frame(socket, frame, state)
    if Map.has_key?(state.connections, socket), do: :inet.setopts(socket, active: :once)
    {:noreply, state}
  end

  def handle_info({:credential_done, socket}, state) do
    case state.connections[socket] do
      %{in_flight: count} when count > 0 ->
        {:noreply, put_in(state, [:connections, socket, :in_flight], count - 1)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:tcp_closed, socket}, state), do: {:noreply, close_connection(state, socket)}

  def handle_info({:tcp_error, socket, _reason}, state) do
    record_invalid(state)
    {:noreply, close_connection(state, socket)}
  end

  def handle_info({:authentication_timeout, socket}, state) do
    case state.connections[socket] do
      %{auth_state: auth_state} when auth_state in [:authenticated, :local] ->
        {:noreply, state}

      nil ->
        {:noreply, state}

      _ ->
        record_auth_rejection(state, nil, "timeout")
        {:noreply, close_connection(state, socket)}
    end
  end

  def handle_info(_, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    :gen_tcp.close(state.listener)
    Enum.each(state.connections, fn {socket, _} -> :gen_tcp.close(socket) end)
    File.rm(state.socket_path)
    :ok
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  defp persisted_runtime(nil), do: {nil, 1}

  defp persisted_runtime(dir) do
    case IdentityStore.load(dir) do
      {:ok, material} ->
        :ok = CertVerifier.configure_trust(material.ca_chain_pem)
        {material.agent_id, Map.get(material.identity, "minimum_uds_auth_version", 1)}

      _ ->
        {nil, 1}
    end
  end

  defp handle_frame(socket, frame, state) when byte_size(frame) > @frame_limit do
    record_invalid(state)
    close_connection(state, socket)
  end

  defp handle_frame(socket, frame, state) do
    case Jason.decode(frame) do
      {:ok, %{"request_id" => id, "action" => action, "params" => params}}
      when is_binary(id) and is_binary(action) and is_map(params) ->
        state = count(state, :total_requests)

        case state.connections[socket] do
          nil -> state
          connection -> dispatch(socket, id, action, params, connection, state)
        end

      _ ->
        record_invalid(state)
        close_connection(state, socket)
    end
  end

  defp dispatch(
         socket,
         id,
         "authenticate",
         params,
         %{auth_state: auth_state} = connection,
         state
       )
       when auth_state in [:unauthenticated, :application] do
    connection = %{connection | auth_state: :application}
    state = put_in(state, [:connections, socket], connection)
    version = params["auth_version"]

    cond do
      version not in [nil, 1, 2] or (version != 2 and state.minimum_uds_auth_version == 2) ->
        reject_auth(state, socket, id, "INCOMPATIBLE_VERSION", true, "incompatible_version")

      is_nil(state.agent_id) ->
        reject_auth(state, socket, id, "ENROLLMENT_IN_PROGRESS", false, "invalid_identity")

      true ->
        authenticate(socket, id, params, connection, state, version || 1)
    end
  end

  defp dispatch(
         socket,
         id,
         "authenticate_proof",
         params,
         %{auth_state: :challenge} = connection,
         state
       ) do
    challenge = connection.challenge

    with 2 <- params["auth_version"],
         true <- params["connection_id"] == challenge.connection_id,
         true <- params["challenge_id"] == challenge.challenge_id,
         true <- params["signature_algorithm"] == challenge.signature_algorithm,
         {:ok, signature} <- decode_base64(params["signature"]),
         :ok <- UDSAuth.verify_proof(challenge, signature, challenge.principal.public_key) do
      connection = %{
        connection
        | auth_state: :authenticated,
          auth_version: 2,
          principal: Map.take(challenge.principal, [:app_id, :canonical_fingerprint]),
          challenge: nil
      }

      Process.cancel_timer(connection.timer)

      reply(socket, id, %{
        authenticated: true,
        app_id: connection.principal.app_id,
        auth_version: 2
      })

      state |> put_in([:connections, socket], connection) |> count(:auth_successes)
    else
      _ -> reject_auth(state, socket, id, "PROOF_FAILED", true, "proof_failed")
    end
  end

  defp dispatch(socket, id, action, _params, _connection, state)
       when action in ["authenticate", "authenticate_proof"],
       do: reject_auth(state, socket, id, "PROOF_FAILED", true, "proof_failed")

  defp dispatch(socket, id, "ping", _params, _connection, state) do
    reply(socket, id, %{message: "pong"})
    state
  end

  defp dispatch(socket, id, "credential_timings", params, %{auth_state: auth_state}, state)
       when auth_state in [:unauthenticated, :local] and map_size(params) == 0 and
              not is_nil(state.timings) do
    reply(socket, id, Timings.snapshot(state.timings))
    state
  end

  # Initialization only: no secret is fetched and no credential grant is cached.
  # The current Connection is checked too, since a previously negotiated UDS
  # capability alone does not establish that Core is still connected.
  defp dispatch(socket, id, "credential_ready", params, %{auth_state: auth_state}, state)
       when auth_state in [:unauthenticated, :local] and map_size(params) == 0 do
    ready =
      is_binary(state.agent_id) and state.host_credentials_capable and
        Connection.host_credentials_ready?() and Provider.ready?()

    reply(socket, id, %{ready: ready})
    state
  end

  defp dispatch(socket, id, "credential_ready", _params, _connection, state),
    do: fail(state, socket, id, "AGENT_SCOPE_REQUIRED", false)

  defp dispatch(
         socket,
         id,
         "get_secret",
         params,
         %{auth_state: :authenticated} = connection,
         state
       ) do
    audited_read(socket, id, params, connection, state)
  end

  defp dispatch(socket, id, "get_secret", params, %{auth_state: auth_state} = connection, state)
       when auth_state in [:unauthenticated, :local] do
    cond do
      is_nil(state.agent_id) ->
        audited_reject(socket, id, params, state, "ENROLLMENT_IN_PROGRESS", "invalid_identity")

      not state.local_socket_read_capable ->
        audited_reject(socket, id, params, state, "INCOMPATIBLE_VERSION", "incompatible_version")

      Enum.any?(Map.keys(params), &(&1 not in ["path", "client_correlation_id"])) ->
        audited_reject(socket, id, params, state, "FORBIDDEN", "invalid_request")

      true ->
        connection = %{connection | auth_state: :local, local_agent_id: state.agent_id}
        Process.cancel_timer(connection.timer)
        state = put_in(state, [:connections, socket], connection)
        audited_read(socket, id, params, connection, state)
    end
  end

  defp dispatch(socket, id, "get_secret", params, _connection, state) do
    audited_reject(socket, id, params, state, "PROOF_REQUIRED", "proof_required")
  end

  # Host credentials and static secret publication are Agent-scoped: served on
  # local connections only, never by downgrading an application-authenticated
  # connection.
  defp dispatch(socket, id, action, params, %{auth_state: auth_state} = connection, state)
       when action in @agent_scope_actions and auth_state in [:unauthenticated, :local] do
    cond do
      is_nil(state.agent_id) ->
        credential_reject(socket, id, action, state, "ENROLLMENT_IN_PROGRESS")

      not agent_scope_capable?(state, action) ->
        credential_reject(socket, id, action, state, "INCOMPATIBLE_VERSION")

      connection.in_flight >= @max_in_flight_per_connection ->
        credential_reject(socket, id, action, state, "BUSY")

      true ->
        start_credential_task(socket, id, action, params, connection, state)
    end
  end

  defp dispatch(socket, id, action, _params, _connection, state)
       when action in @agent_scope_actions,
       do: credential_reject(socket, id, action, state, "AGENT_SCOPE_REQUIRED")

  defp dispatch(socket, id, _action, _params, %{auth_state: :authenticated}, state) do
    record_invalid(state)
    fail(state, socket, id, "UNAVAILABLE", false)
  end

  defp dispatch(socket, id, _action, _params, _connection, state) do
    record_invalid(state)
    fail(state, socket, id, "PROOF_REQUIRED", false)
  end

  defp start_credential_task(socket, id, action, params, connection, state) do
    server = self()
    timings = if action == "credential_get", do: state.timings
    context = %{agent_id: state.agent_id, timeout: state.request_timeout, timings: timings}
    queued = Timings.start(timings)

    task =
      Task.Supervisor.start_child(state.credential_tasks, fn ->
        try do
          Timings.record(timings, :queue, queued)

          Timings.measure(timings, :handler, fn ->
            LocalAPI.handle(socket, id, action, params, context)
          end)
        after
          send(server, {:credential_done, socket})
        end
      end)

    case task do
      {:ok, _pid} ->
        Process.cancel_timer(connection.timer)

        connection = %{
          connection
          | auth_state: :local,
            local_agent_id: state.agent_id,
            in_flight: connection.in_flight + 1
        }

        put_in(state, [:connections, socket], connection)

      {:error, _} ->
        credential_reject(socket, id, action, state, "BUSY")
    end
  catch
    :exit, _ -> credential_reject(socket, id, action, state, "BUSY")
  end

  defp agent_scope_capable?(state, action) when action in @secret_write_actions,
    do: state.secret_write_capable

  defp agent_scope_capable?(state, _action), do: state.host_credentials_capable

  defp credential_reject(socket, id, action, state, code) do
    LocalAPI.reject(socket, id, action, state.agent_id, code)
    count(state, :failed_requests)
  end

  defp authenticate(socket, id, params, connection, state, version) do
    with {:ok, pem} <- decode_base64(params["certificate"]),
         {:ok, metadata} <- CertVerifier.verify_app_cert_pem(pem) do
      if version == 2 do
        {:ok, challenge} =
          UDSAuth.new_challenge(state.agent_id, connection.connection_id, metadata)

        reply(socket, id, %{
          auth_version: 2,
          agent_id: challenge.agent_id,
          connection_id: challenge.connection_id,
          challenge_id: challenge.challenge_id,
          challenge: Base.encode64(challenge.nonce),
          certificate_fingerprint: challenge.certificate_fingerprint,
          signature_algorithm: challenge.signature_algorithm,
          expires_at: DateTime.to_iso8601(challenge.expires_at)
        })

        put_in(state, [:connections, socket], %{
          connection
          | auth_state: :challenge,
            challenge: challenge
        })
      else
        principal = Map.take(metadata, [:app_id, :canonical_fingerprint])
        reply(socket, id, %{authenticated: true, app_id: principal.app_id, auth_version: 1})

        state
        |> put_in([:connections, socket], %{
          connection
          | auth_state: :authenticated,
            auth_version: 1,
            principal: principal
        })
        |> count(:auth_successes)
      end
    else
      {:error, "CA_UNAVAILABLE"} -> fail_auth(state, socket, id, "CA_UNAVAILABLE")
      _ -> fail_auth(state, socket, id, "INVALID_CERTIFICATE")
    end
  end

  defp audited_read(socket, id, params, connection, state) do
    started = System.monotonic_time(:microsecond)
    Telemetry.emit(:request_start, %{count: 1}, %{source: "agent", operation: "read"})
    attrs = audit_attrs(Map.put_new(params, "client_correlation_id", id), state, connection)

    with {:ok, audit} <- Journal.admit(attrs),
         {:ok, _} <- Journal.append(audit.reservation, Map.put(attrs, :phase, "attempt")) do
      result =
        if is_nil(attrs.secret_path),
          do: {:error, "FORBIDDEN", nil, {"denied", "invalid_path"}},
          else: read_secret(params["path"], connection, state.request_timeout, audit)

      case result do
        {:ok, data, cache_status, core_event_id} ->
          release =
            Map.merge(attrs, %{
              phase: "release_intent",
              secret_version: data.version,
              cache_status: cache_status,
              core_event_id: core_event_id
            })

          release_response(socket, id, data, audit, release, started, state)

        {:error, code, core_event_id, {outcome, reason}} ->
          attrs = Map.put(attrs, :core_event_id, core_event_id)
          sent = send_error(socket, id, code)
          record_transport(audit, attrs, sent, outcome, reason, started)
          count(state, :failed_requests)
      end
    else
      _ -> audit_unavailable(state, socket, id, started)
    end
  end

  defp release_response(socket, id, data, audit, release, started, state) do
    case Journal.append(audit.reservation, release) do
      {:ok, _} ->
        sent = reply(socket, id, data)
        record_transport(audit, release, sent, "success", "allowed", started)
        state

      _ ->
        audit_unavailable(state, socket, id, started)
    end
  end

  defp audit_unavailable(state, socket, id, started) do
    Telemetry.emit(
      :request_stop,
      %{count: 1, duration_us: max(System.monotonic_time(:microsecond) - started, 0)},
      %{source: "agent", operation: "read", outcome: "error", reason_code: "audit_unavailable"}
    )

    fail(state, socket, id, "AUDIT_UNAVAILABLE", false)
  end

  defp record_transport(audit, attrs, sent, outcome, reason, started) do
    {phase, outcome, reason} =
      case sent do
        :ok -> {"response_sent", outcome, reason}
        _ -> {"response_failed", "error", "transport_error"}
      end

    duration = max(System.monotonic_time(:microsecond) - started, 0)

    metadata = %{
      source: "agent",
      operation: "read",
      outcome: outcome,
      reason_code: reason,
      cache_status: attrs.cache_status
    }

    Telemetry.emit(:response_observation, %{count: 1}, metadata)
    Telemetry.emit(:request_stop, %{count: 1, duration_us: duration}, metadata)

    Journal.finish(
      audit.reservation,
      Map.merge(attrs, %{
        phase: phase,
        outcome: outcome,
        reason_code: reason,
        duration_us: duration
      })
    )
  end

  defp audited_reject(socket, id, params, state, code, reason) do
    attrs = audit_attrs(Map.put_new(params, "client_correlation_id", id), state, nil)

    with {:ok, audit} <- Journal.admit(attrs),
         {:ok, _} <-
           Journal.finish(
             audit.reservation,
             Map.merge(attrs, %{phase: "rejected", outcome: "denied", reason_code: reason})
           ) do
      fail(state, socket, id, code, false)
    else
      _ -> fail(state, socket, id, "AUDIT_UNAVAILABLE", false)
    end
  end

  defp record_invalid(state) do
    attrs = audit_attrs(%{}, state, nil) |> Map.put(:operation, "invalid")

    with {:ok, audit} <- Journal.admit(attrs) do
      Journal.finish(
        audit.reservation,
        Map.merge(attrs, %{phase: "rejected", outcome: "denied", reason_code: "invalid_request"})
      )
    end
  end

  defp audit_attrs(params, state, connection) do
    principal = if connection, do: connection.principal, else: nil

    correlation =
      case Ecto.UUID.cast(params["client_correlation_id"]) do
        {:ok, id} -> id
        _ -> nil
      end

    %{
      operation: "read",
      outcome: "unknown",
      reason_code: "none",
      cache_status: "none",
      agent_id: state.agent_id,
      application_id: if(principal, do: principal.app_id, else: nil),
      identity_status: if(principal, do: "verified", else: "unverified"),
      attribution: if(principal, do: "agent_certificate", else: "none"),
      secret_path: Event.safe_path(params["path"]),
      client_correlation_id: correlation
    }
  end

  defp audit_reason("UNAUTHORIZED"), do: "unauthorized"
  defp audit_reason("FORBIDDEN"), do: "permission_denied"
  defp audit_reason("INCOMPATIBLE_VERSION"), do: "incompatible_version"
  defp audit_reason("VAULT_SEALED"), do: "sealed"
  defp audit_reason(_), do: "core_unavailable"

  defp audit_classification(
         {:error, %{"audit_outcome" => outcome, "audit_reason_code" => reason}},
         code
       )
       when outcome in ~w(success denied error unknown) and is_binary(reason) do
    if Event.reason(reason) == reason,
      do: {outcome, reason},
      else: audit_classification(nil, code)
  end

  defp audit_classification(_, code) do
    outcome =
      if code in ~w(UNAUTHORIZED FORBIDDEN INCOMPATIBLE_VERSION), do: "denied", else: "error"

    {outcome, audit_reason(code)}
  end

  defp read_secret(path, %{auth_state: :local} = connection, timeout, audit)
       when is_binary(path) and path != "" do
    key = {:local, connection.local_agent_id, path}
    correlation = %{audit_request_id: audit.request_id, audit_attempt_id: audit.attempt_id}

    authorized_read(key, fn revision ->
      Connection.get_static_secret_local(Connection, path, revision, correlation, timeout)
    end)
  end

  defp read_secret(path, connection, timeout, audit) when is_binary(path) and path != "" do
    principal = connection.principal
    key = {principal.app_id, principal.canonical_fingerprint, path}

    claims = %{
      app_id: principal.app_id,
      certificate_fingerprint: principal.canonical_fingerprint,
      local_auth_version: connection.auth_version,
      audit_request_id: audit.request_id,
      audit_attempt_id: audit.attempt_id
    }

    authorized_read(key, fn revision ->
      Connection.get_static_secret_for_app(Connection, path, claims, revision, timeout)
    end)
  end

  defp read_secret(_, _, _, _), do: {:error, "FORBIDDEN", nil, {"denied", "invalid_path"}}

  defp authorized_read(key, request) do
    cached = Cache.get_entry(key)

    revision =
      case cached do
        {:ok, entry} -> entry.revision
        _ -> nil
      end

    result = request.(revision)

    cache_status =
      case cached do
        {:ok, _} -> "validated"
        _ -> "miss"
      end

    case read_result(result, cached, key) do
      {:ok, data} -> {:ok, data, cache_status, core_event_id(result)}
      {:error, code} -> {:error, code, core_event_id(result), audit_classification(result, code)}
    end
  catch
    :exit, _ -> {:error, "UNAVAILABLE", nil, {"error", "core_unavailable"}}
  end

  defp core_event_id({status, %{"audit_event_id" => id}}) when status in [:ok, :error] do
    case Ecto.UUID.cast(id) do
      {:ok, normalized} -> normalized
      _ -> nil
    end
  end

  defp core_event_id(_), do: nil

  defp read_result({:ok, %{"not_modified" => true, "revision" => revision}}, cached, key) do
    with {:ok, %{revision: ^revision} = entry} <- cached,
         {:ok, value} <- secret_value(entry.data, Map.get(entry, :value_format)) do
      {:ok, %{value: value, version: entry.version, revision: revision}}
    else
      _ -> unavailable_read(key)
    end
  end

  defp read_result(
         {:ok, %{"value" => value, "version" => version, "revision" => revision} = response},
         _cached,
         key
       )
       when is_integer(version) and is_integer(revision) do
    format = response["value_format"]

    case secret_value(value, format) do
      {:ok, payload} ->
        Cache.put(key, value, version: version, revision: revision, value_format: format)
        {:ok, %{value: payload, version: version, revision: revision}}

      :error ->
        unavailable_read(key)
    end
  end

  defp read_result({:error, %{"reason" => code}}, _cached, key) when is_binary(code) do
    Cache.invalidate(key)
    {:error, public_code(code)}
  end

  defp read_result(_, _cached, key), do: unavailable_read(key)

  defp unavailable_read(key) do
    Cache.invalidate(key)
    {:error, "UNAVAILABLE"}
  end

  defp secret_value(value, "structured") when is_map(value), do: {:ok, value}

  defp secret_value(%{"value" => value} = data, "text")
       when map_size(data) == 1 and is_binary(value),
       do: {:ok, value}

  defp secret_value(%{"value" => value}, nil), do: {:ok, value}
  defp secret_value(value, nil), do: {:ok, value}
  defp secret_value(_, _), do: :error

  defp decode_base64(value) when is_binary(value), do: Base.decode64(value)
  defp decode_base64(_), do: :error

  defp public_code(code)
       when code in ~w(INCOMPATIBLE_VERSION UNAUTHORIZED FORBIDDEN VAULT_SEALED UNAVAILABLE),
       do: code

  defp public_code(_), do: "UNAVAILABLE"

  defp fail_auth(state, socket, id, code) do
    attempts = state.connections[socket].attempts + 1
    state = put_in(state, [:connections, socket, :attempts], attempts) |> count(:auth_failures)
    reject_auth(state, socket, id, code, attempts >= 3, "invalid_identity")
  end

  defp reject_auth(state, socket, id, code, close?, reason) do
    case record_auth_rejection(state, id, reason) do
      {:ok, _} -> fail(state, socket, id, code, close?)
      _ -> fail(state, socket, id, "AUDIT_UNAVAILABLE", close?)
    end
  end

  defp record_auth_rejection(state, id, reason) do
    attrs =
      audit_attrs(%{"client_correlation_id" => id}, state, nil)
      |> Map.put(:operation, "authenticate")
      |> Map.put(:secret_path, nil)

    with {:ok, audit} <- Journal.admit(attrs) do
      Journal.finish(
        audit.reservation,
        Map.merge(attrs, %{phase: "rejected", outcome: "denied", reason_code: reason})
      )
    end
  end

  defp send_error(socket, id, code) do
    :gen_tcp.send(
      socket,
      Jason.encode!(%{request_id: id, status: "error", error: %{code: code, message: code}}) <>
        "\n"
    )
  end

  defp fail(state, socket, id, code, close?) do
    send_error(socket, id, code)
    state = count(state, :failed_requests)
    if close?, do: close_connection(state, socket), else: state
  end

  defp reply(socket, id, data),
    do: :gen_tcp.send(socket, Jason.encode!(%{request_id: id, status: "ok", data: data}) <> "\n")

  defp count(state, counter), do: update_in(state, [:stats, counter], &(&1 + 1))

  defp close_connection(state, socket) do
    case Map.pop(state.connections, socket) do
      {nil, _} ->
        state

      {connection, connections} ->
        Process.cancel_timer(connection.timer)
        :gen_tcp.close(socket)

        %{
          state
          | connections: connections,
            stats: %{state.stats | active_connections: map_size(connections)}
        }
    end
  end
end
