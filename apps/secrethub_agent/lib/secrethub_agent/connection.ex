defmodule SecretHub.Agent.Connection do
  @moduledoc """
  WebSocket client for SecretHub Agent.

  Maintains a persistent WebSocket connection to the SecretHub Core service
  with automatic reconnection and request/reply tracking.

  ## Features

  - Automatic connection with exponential backoff
  - Request/reply pattern with ref matching
  - Server push event handling
  - Heartbeat monitoring
  - mTLS runtime material from trusted enrollment

  ## Usage

      # Start connection (usually via TrustedConnection)
      {:ok, pid} = Connection.start_link(
        agent_id: "agent-prod-01",
        core_url: "wss://secrethub.example.com"
      )

      # Request static secret
      {:ok, secret} = Connection.get_static_secret(pid, "prod.db.password")

      # Request dynamic credentials
      {:ok, creds} = Connection.get_dynamic_secret(pid, "prod.db.postgres.readonly", 3600)

      # Renew lease
      {:ok, renewal} = Connection.renew_lease(pid, lease_id)

  Runtime mTLS material is supplied by `SecretHub.Agent.TrustedConnection`
  after enrollment. Operators do not configure certificate file paths.
  """

  use GenServer

  require Logger

  alias Phoenix.SocketClient
  alias Phoenix.SocketClient.{Channel, Message}
  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.{Cache, CertificateRenewal, IdentityStore, UDSServer}
  alias SecretHub.Shared.Kubernetes.WorkloadRequest
  alias SecretHub.Shared.Schemas.Certificate

  @type state :: %{
          socket: pid() | nil,
          channel: pid() | nil,
          channel_ref: reference() | nil,
          heartbeat_timer: reference() | nil,
          agent_id: String.t(),
          core_url: String.t(),
          cert_pem: binary() | nil,
          private_key: tuple() | nil,
          ca_pem: binary() | nil,
          expected_server_name: String.t() | nil,
          on_runtime_accepted: (map() -> term()) | nil,
          connection_status: :disconnected | :connecting | :connected,
          reconnect_timer: reference() | nil,
          retry_count: non_neg_integer()
        }

  ## Client API

  @doc """
  Start the Connection GenServer.

  ## Options

  - `:agent_id` - Agent identifier (required)
  - `:core_url` - Core WebSocket URL (required)
  - `:cert_pem` - Core-issued Agent certificate PEM (optional, for trusted runtime)
  - `:private_key` - Agent private key tuple (optional, for trusted runtime)
  - `:ca_pem` - Core CA certificate PEM (optional, for trusted runtime)
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc false
  def runtime_topic, do: "agent:runtime"

  @doc false
  def runtime_event(:get_static_secret), do: "secret:read"
  def runtime_event(:get_static_secret_local), do: "secret:read_local"
  def runtime_event(:get_static_secret_for_workload), do: "secret:read_workload"
  def runtime_event(:get_dynamic_secret), do: "secret:read"
  def runtime_event(:renew_lease), do: "secret:lease_renew"
  def runtime_event(:heartbeat), do: "agent:heartbeat"
  def runtime_event(:renew_certificate), do: "agent:certificate:renew"
  def runtime_event(:pull_trust_bundle), do: "pki:client_auth_bundle:get"
  def runtime_event(:submit_bundle_receipt), do: "pki:client_auth_bundle:receipt"
  def runtime_event({:credential, operation}), do: "credential:" <> operation
  def runtime_event({:secret_write, operation}), do: "secret:" <> operation

  @credential_operations ~w(get put delete list)
  @credential_tasks SecretHub.Agent.HostCredentials.Tasks

  @doc "Whether the current runtime connection can serve host credentials."
  def host_credentials_ready?(server \\ __MODULE__, timeout \\ 250) do
    GenServer.call(server, :host_credentials_ready, timeout)
  catch
    :exit, _ -> false
  end

  @doc false
  def certificate_renewal_ready?(server) do
    GenServer.call(server, :certificate_renewal_ready)
  catch
    :exit, _ -> false
  end

  @doc false
  def renew_certificate(server, csr_pem, timeout \\ 10_000) do
    GenServer.call(server, {:renew_certificate, csr_pem, timeout}, timeout + 500)
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, _ -> {:error, :not_connected}
  end

  @doc false
  def use_renewed_certificate(server, material) do
    GenServer.cast(server, {:use_renewed_certificate, material})
  end

  @doc """
  Forwards one Agent-scoped host credential operation to Core. Requests run
  concurrently outside this process; a reply from a replaced runtime channel
  is discarded rather than delivered as a later response.
  """
  def credential_request(operation, payload, timeout, server \\ __MODULE__)
      when operation in @credential_operations do
    GenServer.call(server, {:credential_request, operation, payload, timeout}, timeout + 500)
  catch
    :exit, reason -> credential_call_failure({:credential, operation}, reason)
  end

  @doc """
  Forwards one Agent-scoped static secret publication (`write` or `delete`)
  to Core, with the same concurrency and stale-channel rules as
  `credential_request/4`.
  """
  def secret_write_request(operation, payload, timeout, server \\ __MODULE__)
      when operation in ~w(write delete) do
    GenServer.call(server, {:secret_write_request, operation, payload, timeout}, timeout + 500)
  catch
    :exit, reason -> credential_call_failure({:secret_write, operation}, reason)
  end

  @doc "Returns the current negotiated workload channel, or a redacted failure."
  def kubernetes_route(server \\ __MODULE__) do
    GenServer.call(server, :kubernetes_route, 250)
  catch
    :exit, _ -> {:error, :core_unavailable}
  end

  @doc "Whether Core negotiated v3 evidence ingestion, including during feature disablement."
  def kubernetes_audit_capable?, do: match?({:ok, _}, kubernetes_route())

  @doc "Read once on the authenticated runtime channel without any value cache or retry."
  def get_static_secret_for_workload(payload, timeout) do
    with {:ok, {channel, _, _} = route} <- kubernetes_route(),
         result <-
           credential_push(
             channel,
             runtime_event(:get_static_secret_for_workload),
             payload,
             timeout
           ),
         {:ok, ^route} <- kubernetes_route() do
      result
    else
      {:ok, _} -> {:error, :core_unavailable}
      error -> error
    end
  end

  @doc false
  def in_memory_certs_key(cert_pem, private_key) do
    %{
      cert: pem_entry_der(cert_pem, :Certificate),
      key: private_key_der_entry(private_key)
    }
  end

  @doc """
  Pulls the latest public client auth trust bundle from Core.
  """
  @spec pull_trust_bundle(GenServer.server(), timeout()) :: {:ok, map()} | {:error, term()}
  def pull_trust_bundle(server \\ __MODULE__, timeout \\ 5000) do
    GenServer.call(server, :pull_trust_bundle, timeout)
  end

  @doc """
  Submits a convergence receipt for the client auth trust bundle to Core.
  """
  @spec submit_bundle_receipt(GenServer.server(), map(), timeout()) ::
          {:ok, map()} | {:error, term()}
  def submit_bundle_receipt(server \\ __MODULE__, receipt, timeout \\ 5000) do
    GenServer.call(server, {:submit_bundle_receipt, receipt}, timeout)
  end

  @doc """
  Request a static secret from Core.

  ## Parameters

  - `server` - Connection GenServer pid or name
  - `path` - Secret path in reverse domain notation

  ## Returns

  - `{:ok, %{value: ..., version: ...}}` on success
  - `{:error, reason}` on failure

  ## Example

      {:ok, secret} = Connection.get_static_secret("prod.db.postgres.password")
  """
  @spec get_static_secret(GenServer.server(), String.t(), timeout()) ::
          {:ok, map()} | {:error, term()}
  def get_static_secret(server \\ __MODULE__, path, timeout \\ 5000) do
    GenServer.call(server, {:get_static_secret, path}, timeout)
  end

  @doc "Requests a static secret using only the authenticated Agent's permissions."
  def get_static_secret_local(server, path, known_revision, correlation, timeout) do
    GenServer.call(server, {:get_static_secret_local, path, known_revision, correlation}, timeout)
  end

  @doc """
  Request dynamic credentials from Core.

  ## Parameters

  - `server` - Connection GenServer pid or name
  - `role` - Dynamic secret role
  - `ttl` - Time-to-live in seconds

  ## Returns

  - `{:ok, %{username: ..., password: ..., lease_id: ...}}` on success
  - `{:error, reason}` on failure

  ## Example

      {:ok, creds} = Connection.get_dynamic_secret("prod.db.postgres.readonly", 3600)
  """
  @spec get_dynamic_secret(GenServer.server(), String.t(), integer(), timeout()) ::
          {:ok, map()} | {:error, term()}
  def get_dynamic_secret(server \\ __MODULE__, role, ttl, timeout \\ 5000) do
    GenServer.call(server, {:get_dynamic_secret, role, ttl}, timeout)
  end

  @doc """
  Renew an active lease.

  ## Parameters

  - `server` - Connection GenServer pid or name
  - `lease_id` - Lease UUID to renew

  ## Returns

  - `{:ok, %{lease_id: ..., renewed_ttl: ..., new_expires_at: ...}}` on success
  - `{:error, reason}` on failure

  ## Example

      {:ok, renewal} = Connection.renew_lease(lease_id)
  """
  @spec renew_lease(GenServer.server(), String.t(), timeout()) :: {:ok, map()} | {:error, term()}
  def renew_lease(server \\ __MODULE__, lease_id, timeout \\ 5000) do
    GenServer.call(server, {:renew_lease, lease_id}, timeout)
  end

  @doc """
  Get current connection status.

  Returns `:connected`, `:connecting`, or `:disconnected`.
  """
  @spec status(GenServer.server()) :: atom()
  def status(server \\ __MODULE__) do
    GenServer.call(server, :status)
  end

  @doc "Requests an SSH operation only when its versioned capability was negotiated."
  def ssh_request(server, operation, payload, timeout) do
    GenServer.call(server, {:ssh_request, operation, payload, timeout}, timeout + 100)
  catch
    :exit, _ -> {:error, :ssh_unavailable}
  end

  @doc false
  def ssh_capabilities do
    [{:ssh_lookup_enabled, "ssh_lookup_v1"}, {:ssh_signing_enabled, "ssh_signing_v1"}]
    |> Enum.flat_map(fn {setting, capability} ->
      if Application.get_env(:secrethub_agent, setting, false), do: [capability], else: []
    end)
  end

  @doc false
  def negotiated_ssh_capabilities(advertised, response) do
    remote =
      Map.get(response, "runtime_capabilities", Map.get(response, :runtime_capabilities, []))

    if is_list(remote), do: Enum.filter(advertised, &(&1 in remote)), else: []
  end

  ## GenServer Callbacks

  @impl true
  def init(opts) do
    agent_id = Keyword.fetch!(opts, :agent_id)
    core_url = Keyword.fetch!(opts, :core_url)
    cert_pem = Keyword.get(opts, :cert_pem)
    private_key = Keyword.get(opts, :private_key)
    ca_pem = Keyword.get(opts, :ca_pem)
    expected_server_name = Keyword.get(opts, :expected_server_name)
    on_runtime_accepted = Keyword.get(opts, :on_runtime_accepted)

    state = %{
      socket: nil,
      channel: nil,
      channel_ref: nil,
      heartbeat_timer: nil,
      agent_id: agent_id,
      state_dir: Keyword.get(opts, :state_dir),
      minimum_uds_auth_version: 1,
      certificate_renewal_capable: false,
      renewal_fallback: nil,
      ssh_capabilities: [],
      access_audit_capable: false,
      kubernetes_capable: false,
      local_socket_read_capable: false,
      core_url: core_url,
      cert_pem: cert_pem,
      private_key: private_key,
      ca_pem: ca_pem,
      expected_server_name: expected_server_name,
      on_runtime_accepted: on_runtime_accepted,
      connection_status: :disconnected,
      reconnect_timer: nil,
      retry_count: 0
    }

    Logger.info("Agent Connection initializing", agent_id: agent_id)

    # The socket client tree is linked, not supervised. Trap exits so a
    # transport crash becomes a clean reconnect instead of cascading through
    # this process and the agent supervision tree.
    Process.flag(:trap_exit, true)

    # Start connection asynchronously
    send(self(), :connect)

    {:ok, state}
  end

  def get_static_secret_for_app(server, path, claims, known_revision, timeout) do
    GenServer.call(server, {:get_static_secret_for_app, path, claims, known_revision}, timeout)
  end

  @doc "Uploads a bounded batch only after access_audit_v1 negotiation."
  def submit_audit_batch(events, timeout \\ 10_000) do
    GenServer.call(__MODULE__, {:submit_audit_batch, events, timeout}, timeout + 100)
  catch
    :exit, _ -> {:error, :audit_unavailable}
  end

  @impl true
  def handle_call({:submit_audit_batch, events, timeout}, _from, state) do
    cond do
      state.connection_status != :connected ->
        {:reply, {:error, :audit_unavailable}, state}

      not Map.get(state, :access_audit_capable, false) ->
        {:reply, {:error, :unsupported}, state}

      Enum.any?(events, &(&1["schema_version"] == 3)) and not kubernetes_capable?(state) ->
        {:reply, {:error, :capability_unavailable}, state}

      true ->
        health =
          case Journal.health() do
            {:ok, health} ->
              Map.take(
                health,
                ~w(pending_events pending_bytes quarantined_events oldest_pending_at oldest_pending_age_ms journal_status)
              )

            _ ->
              nil
          end

        result =
          Channel.push(
            state.channel,
            "audit:batch",
            %{"events" => events, "health" => health},
            timeout
          )

        {:reply, result, state}
    end
  catch
    :exit, _ -> {:reply, {:error, :audit_unavailable}, state}
  end

  @impl true
  def handle_call({:ssh_request, operation, payload, timeout}, from, state) do
    capability =
      case operation do
        op when op in ["identities", "authorize_sign", "identity_report"] ->
          "ssh_signing_v1"

        op when op in ["authorized_keys", "known_hosts"] ->
          "ssh_lookup_v1"

        "inventory" ->
          Enum.find(
            Map.get(state, :ssh_capabilities, []),
            &(&1 in ["ssh_lookup_v1", "ssh_signing_v1"])
          )

        _ ->
          nil
      end

    if state.connection_status == :connected and capability != nil and
         capability in Map.get(state, :ssh_capabilities, []) do
      channel = state.channel
      channel_ref = Map.get(state, :channel_ref)
      owner = self()
      tasks = Map.get(state, :ssh_task_supervisor, SecretHub.Agent.SSH.Tasks)

      case Task.Supervisor.start_child(tasks, fn ->
             result = ssh_channel_request(channel, operation, payload, timeout)
             send(owner, {:ssh_result, channel, channel_ref, capability, from, result})
           end) do
        {:ok, _pid} -> {:noreply, state}
        {:error, _} -> {:reply, {:error, :ssh_unavailable}, state}
      end
    else
      {:reply, {:error, :ssh_unavailable}, state}
    end
  catch
    :exit, _ -> {:reply, {:error, :ssh_unavailable}, state}
  end

  @impl true
  def handle_call({:credential_request, operation, payload, timeout}, from, state) do
    cond do
      state.connection_status != :connected ->
        {:reply, {:error, :not_connected}, state}

      not Map.get(state, :host_credentials_capable, false) ->
        {:reply, {:error, %{"reason" => "INCOMPATIBLE_VERSION"}}, state}

      true ->
        start_credential_push(state, from, {:credential, operation}, payload, timeout)
    end
  end

  @impl true
  def handle_call({:secret_write_request, operation, payload, timeout}, from, state) do
    cond do
      state.connection_status != :connected ->
        {:reply, {:error, :not_connected}, state}

      not Map.get(state, :secret_write_capable, false) ->
        {:reply, {:error, %{"reason" => "INCOMPATIBLE_VERSION"}}, state}

      true ->
        start_credential_push(state, from, {:secret_write, operation}, payload, timeout)
    end
  end

  @impl true
  def handle_call({:get_static_secret_local, path, revision, correlation}, from, state) do
    cond do
      state.connection_status != :connected ->
        {:reply, {:error, :not_connected}, state}

      not Map.get(state, :local_socket_read_capable, false) ->
        {:reply, {:error, %{"reason" => "INCOMPATIBLE_VERSION"}}, state}

      true ->
        send_request(state, from, runtime_event(:get_static_secret_local), %{
          "path" => path,
          "known_revision" => revision,
          "audit_request_id" => Map.get(correlation, :audit_request_id),
          "audit_attempt_id" => Map.get(correlation, :audit_attempt_id)
        })
    end
  end

  @impl true
  def handle_call({:get_static_secret_for_app, path, claims, revision}, from, state) do
    if state.connection_status == :connected do
      payload = %{
        "path" => path,
        "app_id" => claims.app_id,
        "certificate_fingerprint" => claims.certificate_fingerprint,
        "local_auth_version" => claims.local_auth_version,
        "known_revision" => revision,
        "audit_request_id" => Map.get(claims, :audit_request_id),
        "audit_attempt_id" => Map.get(claims, :audit_attempt_id)
      }

      send_request(state, from, runtime_event(:get_static_secret), payload)
    else
      {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call({:get_static_secret, path}, from, state) do
    case state.connection_status do
      :connected ->
        send_request(state, from, runtime_event(:get_static_secret), %{"path" => path})

      _ ->
        {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call({:get_dynamic_secret, role, ttl}, from, state) do
    case state.connection_status do
      :connected ->
        send_request(state, from, runtime_event(:get_dynamic_secret), %{
          "path" => role,
          "ttl" => ttl
        })

      _ ->
        {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call({:renew_lease, lease_id}, from, state) do
    case state.connection_status do
      :connected ->
        send_request(state, from, runtime_event(:renew_lease), %{"lease_id" => lease_id})

      _ ->
        {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call(:pull_trust_bundle, from, state) do
    case state.connection_status do
      :connected ->
        send_request(state, from, runtime_event(:pull_trust_bundle), %{})

      _ ->
        {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call({:submit_bundle_receipt, receipt}, from, state) do
    case state.connection_status do
      :connected ->
        send_request(state, from, runtime_event(:submit_bundle_receipt), receipt)

      _ ->
        {:reply, {:error, :not_connected}, state}
    end
  end

  @impl true
  def handle_call(:status, _from, state) do
    {:reply, state.connection_status, state}
  end

  def handle_call(:host_credentials_ready, _from, state) do
    agent_id = Map.get(state, :agent_id)

    ready? =
      state.connection_status == :connected and
        Map.get(state, :host_credentials_capable, false) == true and
        is_binary(agent_id) and agent_id != ""

    {:reply, ready?, state}
  end

  def handle_call(:kubernetes_route, _from, state) do
    result =
      cond do
        state.connection_status != :connected -> {:error, :core_unavailable}
        not kubernetes_capable?(state) -> {:error, :capability_unavailable}
        true -> {:ok, {state.channel, state.channel_ref, state.agent_id}}
      end

    {:reply, result, state}
  end

  def handle_call(:certificate_renewal_ready, _from, state) do
    {:reply, certificate_renewal_ready(state), state}
  end

  def handle_call({:renew_certificate, csr_pem, timeout}, from, state) do
    if certificate_renewal_ready(state) do
      start_credential_push(state, from, :renew_certificate, %{"csr_pem" => csr_pem}, timeout)
    else
      {:reply, {:error, :renewal_unavailable}, state}
    end
  end

  @impl true
  def handle_cast({:sync_uds_runtime, server}, state) when is_pid(server) do
    if state.connection_status == :connected do
      capabilities =
        uds_capabilities(
          Map.get(state, :local_socket_read_capable, false),
          Map.get(state, :host_credentials_capable, false),
          Map.get(state, :secret_write_capable, false)
        )

      send(
        server,
        {:configure_runtime, state.agent_id, state.minimum_uds_auth_version, capabilities}
      )
    end

    {:noreply, state}
  end

  def handle_cast(
        {:use_renewed_certificate, %IdentityStore{certificate_pem: pem}},
        %{renewal_fallback: %{certificate_pem: pem}} = state
      ),
      do: {:noreply, state}

  def handle_cast(
        {:use_renewed_certificate, %IdentityStore{agent_id: agent_id, certificate_pem: pem}},
        %{agent_id: agent_id, cert_pem: pem} = state
      ) do
    if state.connection_status == :connected, do: confirm_certificate_renewal(state)
    {:noreply, state}
  end

  def handle_cast(
        {:use_renewed_certificate, %IdentityStore{agent_id: agent_id} = material},
        %{agent_id: agent_id, state_dir: state_dir} = state
      )
      when is_binary(state_dir) do
    with true <- IdentityStore.renewal_candidate?(state_dir, material.certificate_pem),
         {:ok, private_key} <- X509.PrivateKey.from_pem(material.private_key_pem) do
      state = %{state | renewal_fallback: nil, retry_count: 0}
      {:noreply, switch_certificate(state, material.certificate_pem, private_key)}
    else
      _ -> {:noreply, state}
    end
  end

  # Application-level heartbeat interval; also acts as a liveness watchdog
  # for the runtime channel (the socket client does not reliably surface a
  # server-side channel close to this process).
  @runtime_heartbeat_interval 30_000
  @runtime_heartbeat_timeout 10_000

  @impl true
  def handle_info({:credential_result, channel, generation, kind, from, result}, state) do
    current? =
      state.connection_status == :connected and state.channel == channel and
        Map.get(state, :channel_ref) == generation

    # Retired channels cannot authorize a new delivery. A mutation dispatched on
    # one may nevertheless have committed, so its outcome must remain unknown.
    reply =
      if current?,
        do: credential_result(kind, result),
        else: missing_credential_reply(kind, :not_connected)

    GenServer.reply(from, reply)
    {:noreply, state}
  end

  @impl true
  def handle_info({:ssh_result, channel, generation, capability, from, result}, state) do
    current? =
      state.connection_status == :connected and state.channel == channel and
        Map.get(state, :channel_ref) == generation and
        capability in Map.get(state, :ssh_capabilities, [])

    GenServer.reply(from, if(current?, do: result, else: {:error, :ssh_unavailable}))
    {:noreply, state}
  end

  def handle_info(:connect, %{socket: nil} = state) do
    if state.renewal_fallback == nil and staged_certificate?(state) and
         CertificateRenewal.expired?(state.cert_pem) do
      fallback_to_previous_certificate(state)
    else
      connect_runtime(state)
    end
  end

  def handle_info(:connect, state), do: {:noreply, state}

  # Maximum join attempts while waiting for socket connection (5 seconds total)
  @max_join_attempts 50

  @impl true
  def handle_info({:try_join, socket, attempts}, %{socket: socket} = state)
      when attempts >= @max_join_attempts do
    Logger.error("Timed out waiting for socket connection", agent_id: state.agent_id)
    schedule_reconnect(%{state | connection_status: :disconnected})
  end

  def handle_info({:try_join, socket, attempts}, %{socket: socket} = state) do
    cond do
      SocketClient.connected?(socket) ->
        try_runtime_join(socket, state)

      is_map(state.renewal_fallback) and rejected_socket?(socket) ->
        schedule_reconnect(state, :certificate_rejected)

      state.renewal_fallback == nil and staged_certificate?(state) and rejected_socket?(socket) ->
        fallback_to_previous_certificate(state)

      true ->
        # Socket not connected yet, retry
        Process.send_after(self(), {:try_join, socket, attempts + 1}, 100)
        {:noreply, state}
    end
  end

  def handle_info({:try_join, _socket, _attempts}, state), do: {:noreply, state}

  @impl true
  def handle_info(%Message{event: "agent:uds_auth_floor", payload: payload}, state) do
    case accept_runtime_floor(state, payload) do
      {:ok, next} -> {:noreply, next}
      _ -> schedule_reconnect(state)
    end
  end

  @impl true
  def handle_info(%Message{event: "connected", payload: _payload}, state) do
    Logger.info("Core connection confirmed")
    {:noreply, state}
  end

  @impl true
  def handle_info(%Message{event: "pki:client_auth_bundle:updated", payload: payload}, state) do
    Logger.info("Client Auth trust bundle updated push received",
      agent_id: state.agent_id,
      generation: payload["generation"],
      crl_number: payload["crl_number"]
    )

    if Process.whereis(SecretHub.Agent.PKI.TrustBundleManager) do
      SecretHub.Agent.PKI.TrustBundleManager.sync_bundle()
    end

    {:noreply, state}
  end

  @impl true
  def handle_info(%Message{event: "secret:rotated", payload: payload}, state) do
    Logger.info("Secret rotated notification",
      agent_id: state.agent_id,
      secret_path: payload["secret_path"],
      new_version: payload["new_version"]
    )

    if Process.whereis(Cache),
      do:
        Cache.invalidate_path(
          payload["secret_path"] || payload["path"],
          payload["revision"]
        )

    {:noreply, state}
  end

  @impl true
  def handle_info(%Message{event: "policy:updated", payload: _payload}, state) do
    Logger.info("Policy updated notification", agent_id: state.agent_id)
    if Process.whereis(Cache), do: Cache.clear()
    {:noreply, state}
  end

  @impl true
  def handle_info(%Message{event: event}, state) do
    Logger.info("Received push event", event: event)
    {:noreply, state}
  end

  @impl true
  def handle_info({:chan_close, channel, reason}, %{channel: channel} = state) do
    Logger.warning("WebSocket connection closed: #{safe_reason(reason)}",
      agent_id: state.agent_id
    )

    failure = if reason == :unauthorized, do: :certificate_rejected, else: :transport
    schedule_reconnect(state, failure)
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, reason}, %{channel_ref: ref} = state) do
    Logger.warning("Runtime channel terminated: #{safe_reason(reason)}", agent_id: state.agent_id)
    schedule_reconnect(state)
  end

  def handle_info({:DOWN, _ref, :process, _pid, _reason}, state), do: {:noreply, state}

  @impl true
  def handle_info(:ssh_inventory, %{connection_status: :connected} = state) do
    if Map.get(state, :ssh_capabilities, []) != [] do
      if Process.whereis(SecretHub.Agent.SSH.Tasks) do
        connection = self()

        Task.Supervisor.start_child(SecretHub.Agent.SSH.Tasks, fn ->
          connection
          |> SecretHub.Agent.SSH.Inventory.report()
          |> SecretHub.Agent.SSH.Reconciler.after_inventory(connection)
        end)
      else
        Process.send_after(self(), :ssh_inventory, 1000)
      end
    end

    {:noreply, state}
  end

  def handle_info(:ssh_inventory, state), do: {:noreply, state}

  @impl true
  def handle_info(:runtime_heartbeat, %{connection_status: :connected} = state) do
    # The heartbeat must be acknowledged end-to-end: after a transparent
    # socket-level reconnect the local channel process can stay alive while
    # the server-side topic no longer exists, so process liveness alone
    # cannot detect a dead runtime link.
    if runtime_link_alive?(state) and heartbeat_acknowledged?(state.channel) do
      if Map.get(state, :ssh_capabilities, []) != [], do: send(self(), :ssh_inventory)
      {:noreply, %{state | heartbeat_timer: schedule_runtime_heartbeat()}}
    else
      Logger.warning("Runtime connection lost (heartbeat check); reconnecting",
        agent_id: state.agent_id
      )

      schedule_reconnect(state)
    end
  end

  def handle_info(:runtime_heartbeat, state), do: {:noreply, state}

  @impl true
  def handle_info({:EXIT, pid, reason}, %{socket: pid} = state) do
    Logger.warning("Socket client exited: #{safe_reason(reason)}", agent_id: state.agent_id)
    schedule_reconnect(%{state | socket: nil})
  end

  # Exits from already-replaced socket trees and other linked helpers are
  # expected during teardown; the active socket is handled above.
  def handle_info({:EXIT, _pid, _reason}, state), do: {:noreply, state}

  @impl true
  def handle_info({:timeout, ref, :reconnect}, %{reconnect_timer: ref} = state) do
    Logger.info("Reconnecting to Core", agent_id: state.agent_id)
    send(self(), :connect)
    {:noreply, %{state | reconnect_timer: nil}}
  end

  def handle_info({:timeout, _ref, :reconnect}, state), do: {:noreply, state}

  def handle_info(_message, state) do
    Logger.debug("Ignoring unexpected connection message",
      agent_id: state.agent_id
    )

    {:noreply, state}
  end

  @impl true
  def terminate(_reason, state) do
    stop_socket(state)
    :ok
  end

  ## Private Functions

  defp connect_runtime(state) do
    Logger.info("Attempting to connect to Core", agent_id: state.agent_id)

    case connect_to_core(state) do
      {:ok, socket} ->
        # Socket connects asynchronously; schedule join attempt
        Process.send_after(self(), {:try_join, socket, 0}, 100)

        {:noreply,
         %{state | socket: socket, connection_status: :connecting, reconnect_timer: nil}}

      {:error, reason} ->
        Logger.error("Failed to connect to Core: #{safe_reason(reason)}",
          agent_id: state.agent_id
        )

        schedule_reconnect(state)
    end
  end

  defp try_runtime_join(socket, state) do
    case join_channel(socket, state) do
      {:ok, response, channel} ->
        Logger.info("Successfully connected to Core",
          agent_id: state.agent_id,
          channel: connection_topic(state)
        )

        accept_runtime_join(state, response, channel)

      {:error, %{"reason" => "runtime_not_authorized"}} ->
        fallback_to_previous_certificate(state)

      {:error, reason} ->
        Logger.error("Failed to join channel: #{safe_reason(reason)}", agent_id: state.agent_id)
        schedule_reconnect(state)
    end
  end

  defp rejected_socket?(socket) do
    match?(
      %{last_error: {:unexpected_status, status}} when status in [401, 403],
      SocketClient.connection_info(socket)
    )
  catch
    :exit, _ -> false
  end

  defp staged_certificate?(%{state_dir: dir, cert_pem: pem})
       when is_binary(dir) and is_binary(pem),
       do: IdentityStore.renewal_candidate?(dir, pem)

  defp staged_certificate?(_state), do: false

  defp fallback_to_previous_certificate(
         %{state_dir: dir, cert_pem: candidate, renewal_fallback: nil} = state
       )
       when is_binary(dir) and is_binary(candidate) do
    with {:ok, original} <- IdentityStore.previous_for_renewal(dir, candidate),
         {:ok, attrs} <- Certificate.from_pem(original.certificate_pem),
         true <- DateTime.compare(attrs.valid_until, DateTime.utc_now()) == :gt,
         {:ok, private_key} <- X509.PrivateKey.from_pem(original.private_key_pem) do
      fallback = %{certificate_pem: candidate, private_key: state.private_key}
      Logger.warning("Staged Agent certificate cannot connect; checking the previous leaf")

      {:noreply,
       switch_certificate(
         %{state | renewal_fallback: fallback},
         original.certificate_pem,
         private_key
       )}
    else
      _ -> schedule_reconnect(%{state | renewal_fallback: :attempted})
    end
  end

  defp fallback_to_previous_certificate(%{renewal_fallback: fallback} = state)
       when is_map(fallback),
       do: schedule_reconnect(state, :certificate_rejected)

  defp fallback_to_previous_certificate(state), do: schedule_reconnect(state)

  defp switch_certificate(state, certificate_pem, private_key) do
    state = stop_socket(state)
    cancel_reconnect(state)
    send(self(), :connect)

    %{
      state
      | cert_pem: certificate_pem,
        private_key: private_key,
        connection_status: :disconnected,
        reconnect_timer: nil
    }
  end

  defp schedule_runtime_heartbeat do
    Process.send_after(self(), :runtime_heartbeat, @runtime_heartbeat_interval)
  end

  defp runtime_link_alive?(state) do
    state.socket != nil and Process.alive?(state.socket) and
      SocketClient.connected?(state.socket) and
      state.channel != nil and Process.alive?(state.channel)
  end

  defp heartbeat_acknowledged?(channel) do
    case Channel.push(channel, runtime_event(:heartbeat), %{}, @runtime_heartbeat_timeout) do
      {:ok, _reply} -> true
      {:error, _reason} -> false
    end
  catch
    :exit, _reason -> false
  end

  # Tear down the socket supervisor (it is linked, not supervised) so that a
  # reconnect cannot leak the previous client tree or its monitors.
  defp stop_socket(state) do
    if state.heartbeat_timer, do: Process.cancel_timer(state.heartbeat_timer)
    if state.channel_ref, do: Process.demonitor(state.channel_ref, [:flush])

    if state.socket && Process.alive?(state.socket) do
      Process.unlink(state.socket)
      stop_socket_supervisor(state.socket)
    end

    %{
      state
      | socket: nil,
        channel: nil,
        channel_ref: nil,
        heartbeat_timer: nil,
        certificate_renewal_capable: false,
        ssh_capabilities: [],
        access_audit_capable: false,
        kubernetes_capable: false
    }
    |> Map.put(:local_socket_read_capable, false)
  end

  defp stop_socket_supervisor(socket) do
    Supervisor.stop(socket, :shutdown, 5_000)
  catch
    :exit, _ -> Process.exit(socket, :kill)
  end

  defp connect_to_core(state) do
    socket_opts = build_socket_opts(state)

    Logger.debug("Connecting to WebSocket",
      agent_id: state.agent_id
    )

    case SocketClient.start_link(socket_opts) do
      {:ok, socket} ->
        {:ok, socket}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp build_socket_opts(state) do
    url =
      state.core_url
      |> URI.parse()
      |> Map.put(:path, "/agent/socket/websocket")
      |> URI.to_string()

    base_opts = [
      url: url,
      json_library: Jason,
      transport: Phoenix.SocketClient.Transports.Websocket,
      topic_channel_map: %{runtime_topic() => SecretHub.Agent.RuntimeChannel},
      heartbeat_interval: 30_000,
      reconnect_interval: 5_000
    ]

    # Add mTLS options if certificates are configured and exist
    if should_use_mtls?(state) do
      Logger.info("Connecting with mTLS authentication",
        agent_id: state.agent_id
      )

      transport_opts = build_mtls_transport_opts(state)

      base_opts
      |> Keyword.put(:transport_opts, transport_opts)
    else
      Logger.info("Connecting without mTLS certificate material",
        agent_id: state.agent_id
      )

      base_opts
    end
  end

  defp should_use_mtls?(state),
    do: is_binary(state.cert_pem) and not is_nil(state.private_key) and is_binary(state.ca_pem)

  defp build_mtls_transport_opts(state) do
    common_opts = [
      versions: [:"tlsv1.2", :"tlsv1.3"],
      server_name_indication: expected_server_name(state),
      customize_hostname_check: [
        match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
      ]
    ]

    [
      ssl:
        [
          verify: :verify_peer,
          certs_keys: [in_memory_certs_key(state.cert_pem, state.private_key)],
          cacerts: pem_entries_der(state.ca_pem, :Certificate)
        ] ++ common_opts
    ]
  end

  defp expected_server_name(%{expected_server_name: server_name}) when is_binary(server_name) do
    to_charlist(server_name)
  end

  defp expected_server_name(state), do: extract_hostname(state.core_url)

  defp extract_hostname(url) do
    url
    |> URI.parse()
    |> Map.get(:host, "localhost")
    |> to_charlist()
  end

  defp join_channel(socket, state) do
    topic = connection_topic(state)

    Logger.debug("Joining channel", topic: topic)

    case Channel.join(socket, topic, join_payload(state)) do
      {:ok, response, channel} ->
        {:ok, response, channel}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc false
  def notify_runtime_accepted(%{on_runtime_accepted: callback} = state, payload)
      when is_function(callback, 1) do
    try do
      callback.(payload)
    rescue
      error ->
        Logger.error("Runtime accepted callback failed",
          error: error.__struct__
        )
    catch
      kind, _reason ->
        Logger.error(
          "Runtime accepted callback failed",
          error: kind
        )
    end

    %{state | on_runtime_accepted: nil}
  end

  def notify_runtime_accepted(state, _payload), do: state

  defp accept_runtime_join(state, response, channel) do
    case accept_runtime_floor(state, response) do
      {:ok, floor_state} ->
        next_state =
          floor_state
          |> finish_certificate_renewal()
          |> Map.merge(%{
            channel: channel,
            channel_ref: Process.monitor(channel),
            heartbeat_timer: schedule_runtime_heartbeat(),
            connection_status: :connected,
            certificate_renewal_capable:
              CertificateRenewal.capability() in negotiated_ssh_capabilities(
                [CertificateRenewal.capability()],
                response
              ),
            ssh_capabilities: negotiated_ssh_capabilities(ssh_capabilities(), response),
            access_audit_capable:
              "access_audit_v1" in negotiated_ssh_capabilities(["access_audit_v1"], response),
            kubernetes_capable:
              WorkloadRequest.capability() in negotiated_ssh_capabilities(
                [WorkloadRequest.capability()],
                response
              ),
            host_credentials_capable:
              "host_credentials_v1" in negotiated_ssh_capabilities(
                ["host_credentials_v1"],
                response
              ),
            secret_write_capable:
              "secret_write_v1" in negotiated_ssh_capabilities(["secret_write_v1"], response),
            retry_count: 0
          })
          |> notify_runtime_accepted(response)

        if Process.whereis(SecretHub.Agent.PKI.TrustBundleManager) do
          SecretHub.Agent.PKI.TrustBundleManager.sync_bundle()
        end

        if next_state.ssh_capabilities != [], do: Process.send_after(self(), :ssh_inventory, 1000)
        {:noreply, next_state}

      {:error, _} ->
        schedule_reconnect(state)
    end
  end

  defp finish_certificate_renewal(
         %{renewal_fallback: %{certificate_pem: candidate}, state_dir: dir, cert_pem: previous} =
           state
       ) do
    # The authenticated old runtime join is the authority for retaining the
    # old credentials. A failed probe leaves the pending replacement intact.
    case IdentityStore.defer_renewal(dir, previous, candidate) do
      :ok -> Logger.info("Continuing the authorized previous Agent certificate session")
      {:error, _} -> Logger.warning("Could not defer staged Agent certificate; will retry")
    end

    %{state | renewal_fallback: nil}
  end

  defp finish_certificate_renewal(state) do
    confirm_certificate_renewal(state)
    %{state | renewal_fallback: nil}
  end

  defp confirm_certificate_renewal(%{state_dir: dir, cert_pem: certificate})
       when is_binary(dir) and is_binary(certificate) do
    case IdentityStore.confirm_renewal(dir, certificate) do
      :ok ->
        :ok

      {:error, _} ->
        Logger.warning("Could not finalize local Agent certificate storage; will retry")
    end
  end

  defp confirm_certificate_renewal(_), do: :ok

  defp certificate_renewal_ready(state) do
    state.connection_status == :connected and should_use_mtls?(state) and
      Map.get(state, :certificate_renewal_capable, false)
  end

  @doc false
  def accept_runtime_floor(state, payload) do
    floor =
      Map.get(payload, "minimum_uds_auth_version", Map.get(payload, :minimum_uds_auth_version))

    with true <- floor in [1, 2],
         {:ok, persisted} <- persist_auth_floor(state, floor) do
      local? =
        if Map.has_key?(payload, "runtime_capabilities") or
             Map.has_key?(payload, :runtime_capabilities) do
          "local_socket_read_v1" in negotiated_ssh_capabilities(["local_socket_read_v1"], payload)
        else
          Map.get(state, :local_socket_read_capable, false)
        end

      credentials? =
        if Map.has_key?(payload, "runtime_capabilities") or
             Map.has_key?(payload, :runtime_capabilities) do
          "host_credentials_v1" in negotiated_ssh_capabilities(["host_credentials_v1"], payload)
        else
          Map.get(state, :host_credentials_capable, false)
        end

      writes? =
        if Map.has_key?(payload, "runtime_capabilities") or
             Map.has_key?(payload, :runtime_capabilities) do
          "secret_write_v1" in negotiated_ssh_capabilities(["secret_write_v1"], payload)
        else
          Map.get(state, :secret_write_capable, false)
        end

      capabilities = uds_capabilities(local?, credentials?, writes?)
      if Process.whereis(Cache), do: Cache.clear()

      if Process.whereis(UDSServer),
        do: UDSServer.configure_runtime(state.agent_id, persisted, capabilities)

      {:ok,
       state
       |> Map.put(:minimum_uds_auth_version, persisted)
       |> Map.put(:local_socket_read_capable, local?)
       |> Map.put(:host_credentials_capable, credentials?)
       |> Map.put(:secret_write_capable, writes?)}
    else
      _ -> {:error, :trusted_state_unavailable}
    end
  end

  defp persist_auth_floor(%{state_dir: dir}, floor) when is_binary(dir),
    do: IdentityStore.persist_minimum_uds_auth_version(dir, floor)

  defp persist_auth_floor(_state, _floor), do: {:error, :trusted_state_unavailable}

  defp kubernetes_capable?(state) do
    Map.get(state, :kubernetes_capable, false) and Map.get(state, :access_audit_capable, false) and
      should_use_mtls?(state)
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  defp connection_topic(_state), do: runtime_topic()

  defp join_payload(state) do
    %{
      "runtime_capabilities" => [
        CertificateRenewal.capability(),
        "uds_auth_v2",
        "access_audit_v1",
        WorkloadRequest.capability(),
        "local_socket_read_v1",
        "host_credentials_v1",
        "secret_write_v1" | ssh_capabilities()
      ],
      "agent_id" => state.agent_id,
      "name" => state.agent_id,
      "hostname" => local_hostname(),
      "version" => app_version(),
      "mode" => if(should_use_mtls?(state), do: "trusted_runtime", else: "local_dev")
    }
  end

  defp local_hostname do
    case :inet.gethostname() do
      {:ok, hostname} -> to_string(hostname)
      {:error, _reason} -> "localhost"
    end
  end

  defp app_version do
    case Application.spec(:secrethub_agent, :vsn) do
      nil -> "unknown"
      version -> to_string(version)
    end
  end

  defp pem_entry_der(pem, type) do
    pem
    |> :public_key.pem_decode()
    |> Enum.find_value(fn
      {^type, der, _} -> der
      _entry -> nil
    end)
  end

  defp pem_entries_der(pem, type) do
    pem
    |> :public_key.pem_decode()
    |> Enum.flat_map(fn
      {^type, der, _} -> [der]
      _entry -> []
    end)
  end

  defp private_key_der_entry(private_key) when is_tuple(private_key) do
    type = elem(private_key, 0)
    {type, :public_key.der_encode(type, private_key)}
  end

  defp ssh_channel_request(channel, operation, payload, timeout) do
    Channel.push(channel, "ssh:" <> operation, payload, timeout)
  rescue
    _ -> {:error, :ssh_unavailable}
  catch
    _, _ -> {:error, :ssh_unavailable}
  end

  defp uds_capabilities(local?, credentials?, writes?) do
    Enum.flat_map(
      [
        {local?, "local_socket_read_v1"},
        {credentials?, "host_credentials_v1"},
        {writes?, "secret_write_v1"}
      ],
      fn {enabled?, capability} -> if enabled?, do: [capability], else: [] end
    )
  end

  defp start_credential_push(state, from, kind, payload, timeout) do
    channel = state.channel
    generation = Map.get(state, :channel_ref)
    owner = self()
    event = runtime_event(kind)
    tasks = Map.get(state, :credential_task_supervisor, @credential_tasks)

    push = fn ->
      result = credential_push(channel, event, payload, timeout)
      send(owner, {:credential_result, channel, generation, kind, from, result})
    end

    case Task.Supervisor.start_child(tasks, push) do
      {:ok, _pid} -> {:noreply, state}
      {:error, _} -> {:reply, {:error, :busy}, state}
    end
  catch
    :exit, _ -> {:reply, {:error, :busy}, state}
  end

  defp credential_push(channel, event, payload, timeout) do
    Channel.push(channel, event, payload, timeout)
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, _ -> {:error, :not_connected}
  end

  # No Connection process means the request was never dispatched. All other
  # exits may occur after it started a Core push; mutations are never retried.
  defp credential_call_failure(_kind, {:noproc, _}), do: {:error, :not_connected}

  defp credential_call_failure(kind, {:timeout, _}),
    do: missing_credential_reply(kind, :timeout)

  defp credential_call_failure(kind, _reason),
    do: missing_credential_reply(kind, :not_connected)

  defp credential_result(_kind, {:ok, response} = result) when is_map(response), do: result

  defp credential_result(_kind, {:error, %{"reason" => reason}} = result)
       when is_binary(reason) and reason != "",
       do: result

  defp credential_result(kind, {:error, reason}), do: missing_credential_reply(kind, reason)
  defp credential_result(kind, _other), do: missing_credential_reply(kind, :invalid_response)

  defp missing_credential_reply({:credential, operation}, _reason)
       when operation in ~w(put delete),
       do: {:error, :unconfirmed}

  defp missing_credential_reply({:secret_write, _operation}, _reason),
    do: {:error, :unconfirmed}

  defp missing_credential_reply(_kind, reason), do: {:error, reason}

  defp send_request(state, _from, event, payload) do
    Logger.debug("Sending request", event: event)

    result =
      case Channel.push(state.channel, event, payload) do
        {:ok, response} -> {:ok, response}
        {:error, reason} -> {:error, reason}
      end

    {:reply, result, state}
  end

  @doc false
  def backoff_delay(retry_count) do
    base_delay = min(1000 * :math.pow(2, min(retry_count, 6)), 60_000) |> round()
    jitter = round(base_delay * 0.25 * (:rand.uniform() - 0.5))
    max(100, base_delay + jitter)
  end

  defp schedule_reconnect(state, failure \\ :transport) do
    state = state |> stop_socket() |> resume_candidate(failure)
    cancel_reconnect(state)
    if Process.whereis(Cache), do: Cache.clear()
    retry_count = state.retry_count
    delay = backoff_delay(retry_count)

    Logger.info("Scheduling reconnect",
      delay_ms: delay,
      retry_count: retry_count,
      agent_id: state.agent_id
    )

    timer = :erlang.start_timer(delay, self(), :reconnect)

    {:noreply,
     %{
       state
       | connection_status: :connecting,
         reconnect_timer: timer,
         retry_count: retry_count + 1
     }}
  end

  defp resume_candidate(
         %{renewal_fallback: %{certificate_pem: candidate, private_key: key}} = state,
         failure
       ) do
    # A transport failure did not tell us which certificate Core authorizes.
    # It can probe the previous leaf again after reconnect backoff.
    fallback = if failure == :certificate_rejected, do: :attempted, else: nil
    %{state | cert_pem: candidate, private_key: key, renewal_fallback: fallback}
  end

  defp resume_candidate(state, _failure), do: state

  defp cancel_reconnect(%{reconnect_timer: ref}) when is_reference(ref),
    do: Process.cancel_timer(ref)

  defp cancel_reconnect(_state), do: :ok

  defp safe_reason(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp safe_reason({kind, _}) when is_atom(kind), do: Atom.to_string(kind)
  defp safe_reason(_), do: "runtime_unavailable"
end
