defmodule SecretHub.Agent.RuntimeBootstrapper do
  @moduledoc """
  Boots the trusted Agent runtime connection from stored identity material or
  by completing the pending enrollment workflow first.
  """

  use GenServer

  require Logger

  alias SecretHub.Agent.{
    CertificateRenewal,
    CertVerifier,
    Connection,
    EndpointManager,
    Enrollment,
    IdentityStore,
    TrustedConnection,
    UDSServer
  }

  @default_state_dir "~/.local/state/secrethub/agent"
  @default_connect_timeout_ms 10_000
  @renewal_recheck_ms 60_000
  @finalize_retry_base_ms 1_000
  @finalize_retry_max_ms 60_000
  @allow_insecure_enrollment_default Mix.env() in [:dev, :test]

  defstruct [
    :core_url,
    :core_endpoints,
    :state_dir,
    :enrollment_opts,
    :runtime_pid,
    :pending_finalization,
    :renewal_timer,
    :renewal_task,
    renewal_failures: 0,
    enrollment_retry_count: 0
  ]

  @type state :: %__MODULE__{
          core_url: binary(),
          core_endpoints: [binary()],
          state_dir: Path.t(),
          enrollment_opts: keyword(),
          runtime_pid: pid() | nil,
          pending_finalization: map() | nil,
          renewal_timer: reference() | nil,
          renewal_task: Task.t() | nil,
          renewal_failures: non_neg_integer(),
          enrollment_retry_count: non_neg_integer()
        }

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc false
  @spec plan_start(Path.t()) ::
          {:ok, :ready_for_runtime, IdentityStore.t()}
          | {:ok, :ready_for_runtime, IdentityStore.t(), map()}
          | {:ok, :needs_enrollment}
          | {:error, term()}
  def plan_start(state_dir) do
    case IdentityStore.load(state_dir) do
      {:ok, material} -> ready_runtime_plan(state_dir, material)
      {:error, :missing_trusted_material} -> {:ok, :needs_enrollment}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc false
  @spec enrollment_core_url(binary()) ::
          {:ok, binary()} | {:error, :invalid_enrollment_url | :insecure_enrollment_url}
  def enrollment_core_url(core_url) when is_binary(core_url) do
    core_url
    |> enrollment_uri()
    |> normalize_enrollment_uri()
    |> validate_enrollment_core_url()
  end

  defp enrollment_uri(core_url) do
    uri = URI.parse(core_url)

    if is_nil(uri.scheme) and is_nil(uri.host) and binary_present?(uri.path) do
      URI.parse("https://#{core_url}")
    else
      uri
    end
  end

  defp normalize_enrollment_uri(%URI{} = uri) do
    scheme =
      case uri.scheme do
        "ws" -> "http"
        "wss" -> "https"
        nil -> "https"
        other -> other
      end

    %{uri | scheme: scheme, path: nil, query: nil, fragment: nil}
  end

  defp validate_enrollment_core_url(%URI{scheme: scheme, host: host} = uri)
       when scheme in ["http", "https"] and is_binary(host) and host != "" do
    url = URI.to_string(uri)

    cond do
      scheme == "https" -> {:ok, url}
      allow_insecure_enrollment?() -> {:ok, url}
      true -> {:error, :insecure_enrollment_url}
    end
  end

  defp validate_enrollment_core_url(_uri), do: {:error, :invalid_enrollment_url}

  defp allow_insecure_enrollment? do
    Application.get_env(
      :secrethub_agent,
      :allow_insecure_enrollment,
      @allow_insecure_enrollment_default
    )
  end

  @doc false
  @spec trusted_connection_opts(IdentityStore.t(), (map() -> term()) | nil) :: keyword()
  def trusted_connection_opts(%IdentityStore{} = material, on_runtime_accepted \\ nil) do
    [
      agent_id: material.agent_id,
      connect_info: material.connect_info,
      certificate_pem: material.certificate_pem,
      private_key_pem: material.private_key_pem,
      ca_pem: material.ca_chain_pem,
      on_runtime_accepted: on_runtime_accepted
    ]
  end

  @doc false
  @spec runtime_accepted_callback(pid()) :: (map() -> :ok)
  def runtime_accepted_callback(owner \\ self()) when is_pid(owner) do
    fn payload ->
      send(owner, {:runtime_accepted, payload})
      :ok
    end
  end

  @impl true
  def init(opts) do
    core_url = Keyword.fetch!(opts, :core_url)

    state = %__MODULE__{
      core_url: core_url,
      core_endpoints: Keyword.get(opts, :core_endpoints, [core_url]),
      state_dir: Keyword.get_lazy(opts, :state_dir, &default_state_dir/0),
      enrollment_opts: Keyword.get(opts, :enrollment_opts, [])
    }

    {:ok, state, {:continue, :start_runtime}}
  end

  @impl true
  def handle_continue(:start_runtime, state) do
    case plan_start(state.state_dir) do
      {:ok, :needs_enrollment} -> enroll_and_start_runtime(state)
      plan -> start_persisted_runtime(plan, state)
    end
  end

  defp start_persisted_runtime(plan, state) do
    case plan do
      {:ok, :ready_for_runtime, material} ->
        start_runtime(material, nil, state)

      {:ok, :ready_for_runtime, material, pending} ->
        case pending_enrollment_core_url(pending, state) do
          {:ok, core_url} ->
            finalization = pending_finalization(core_url, pending, material.connect_info)

            start_enrolled_runtime(
              material,
              runtime_accepted_callback(self()),
              finalization,
              state
            )

          {:error, reason} ->
            {:stop, reason, state}
        end

      {:ok, :needs_enrollment} ->
        {:stop, :invalid_trusted_material, state}

      {:error, reason} ->
        {:stop, reason, state}
    end
  end

  @impl true
  def handle_info({:runtime_accepted, payload}, %{pending_finalization: nil} = state) do
    Logger.debug("Runtime accepted without pending enrollment finalization",
      payload: inspect(payload)
    )

    {:noreply, schedule_renewal(state, 0)}
  end

  def handle_info({:runtime_accepted, payload}, state) do
    %{core_url: core_url, pending: pending, timer: timer} = state.pending_finalization
    cancel_timer(timer)

    Logger.info(
      "Trusted runtime accepted by Core " <>
        "(enrollment #{pending["enrollment_id"]}, agent #{payload["agent_id"]})"
    )

    case finalize_success(core_url, pending, state.state_dir) do
      :ok ->
        {:noreply, schedule_renewal(%{state | pending_finalization: nil}, 0)}

      {:error, reason} ->
        {:noreply,
         %{
           state
           | pending_finalization:
               schedule_finalize_success_retry(state.pending_finalization, reason)
         }}
    end
  end

  def handle_info(:runtime_finalize_success_retry, %{pending_finalization: nil} = state) do
    {:noreply, state}
  end

  def handle_info(
        :runtime_finalize_success_retry,
        %{pending_finalization: %{phase: :finalize_success_retry}} = state
      ) do
    %{core_url: core_url, pending: pending} = state.pending_finalization

    case finalize_success(core_url, pending, state.state_dir) do
      :ok ->
        {:noreply, schedule_renewal(%{state | pending_finalization: nil}, 0)}

      {:error, reason} ->
        {:noreply,
         %{
           state
           | pending_finalization:
               schedule_finalize_success_retry(state.pending_finalization, reason)
         }}
    end
  end

  def handle_info(:runtime_finalize_success_retry, state), do: {:noreply, state}

  def handle_info(:runtime_start_retry, %{pending_finalization: nil} = state) do
    {:noreply, state}
  end

  def handle_info(
        :runtime_start_retry,
        %{pending_finalization: %{phase: :runtime_start_retry} = finalization} = state
      ) do
    cancel_timer(finalization.timer)

    case start_runtime_process(finalization.material, finalization.callback, state.state_dir) do
      {:ok, pid} ->
        {:noreply,
         %{
           state
           | runtime_pid: pid,
             pending_finalization: schedule_runtime_accept_timeout(finalization)
         }}

      {:error, {:already_started, pid}} ->
        {:noreply,
         %{
           state
           | runtime_pid: pid,
             pending_finalization: schedule_runtime_accept_timeout(finalization)
         }}

      {:error, reason} ->
        retry =
          schedule_runtime_start_retry(
            finalization,
            finalization.material,
            finalization.callback,
            reason
          )

        {:noreply, %{state | pending_finalization: retry}}
    end
  end

  def handle_info(:runtime_start_retry, state), do: {:noreply, state}

  def handle_info(
        :runtime_accept_timeout,
        %{pending_finalization: %{phase: :finalize_success_retry}} = state
      ) do
    {:noreply, state}
  end

  def handle_info(
        :runtime_accept_timeout,
        %{pending_finalization: %{phase: :runtime_start_retry}} = state
      ) do
    {:noreply, state}
  end

  def handle_info(:runtime_accept_timeout, %{pending_finalization: nil} = state) do
    {:noreply, state}
  end

  # The runtime connection has its own reconnect loop; keep the trusted
  # material and keep waiting rather than wiping state, which would force a
  # full re-enrollment with operator approval for a transient outage.
  def handle_info(:runtime_accept_timeout, state) do
    finalization = state.pending_finalization
    retry_count = Map.get(finalization, :retry_count, 0) + 1
    timeout_ms = Map.get(finalization, :timeout_ms, @default_connect_timeout_ms)

    Logger.warning(
      "Timed out waiting for trusted runtime acceptance " <>
        "(enrollment #{finalization.pending["enrollment_id"]}, attempt #{retry_count}); " <>
        "keeping trusted material and continuing to wait"
    )

    finalization =
      Map.merge(finalization, %{
        phase: :waiting_for_runtime,
        retry_count: retry_count,
        timeout_ms: timeout_ms,
        timer: Process.send_after(self(), :runtime_accept_timeout, timeout_ms)
      })

    {:noreply, %{state | pending_finalization: finalization}}
  end

  def handle_info(:enrollment_retry, %{runtime_pid: nil} = state) do
    handle_continue(:start_runtime, state)
  end

  def handle_info(:enrollment_retry, state), do: {:noreply, state}

  def handle_info(:start_runtime_retry, state),
    do: start_persisted_runtime(plan_start(state.state_dir), state)

  def handle_info({:timeout, timer, :renew_runtime_certificate}, %{renewal_timer: timer} = state) do
    {:noreply, check_certificate_renewal(%{state | renewal_timer: nil})}
  end

  def handle_info({:timeout, _timer, :renew_runtime_certificate}, state), do: {:noreply, state}

  def handle_info({ref, result}, %{renewal_task: %Task{ref: ref}} = state) do
    Process.demonitor(ref, [:flush])
    {:noreply, complete_renewal(result, %{state | renewal_task: nil})}
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{renewal_task: %Task{ref: ref}} = state) do
    {:noreply, retry_renewal(%{state | renewal_task: nil}, :renewal_task_failed)}
  end

  defp check_certificate_renewal(%{state_dir: state_dir} = state) do
    with {:ok, material} <- IdentityStore.load(state_dir) do
      if IdentityStore.renewal_candidate?(state_dir, material.certificate_pem) do
        complete_renewal({:ok, material}, state)
      else
        case CertificateRenewal.decision(state_dir, material) do
          :renew -> request_renewal(state, material)
          {:wait, delay} -> schedule_renewal(%{state | renewal_failures: 0}, delay)
          {:error, reason} -> retry_renewal(state, reason)
        end
      end
    else
      {:error, reason} -> retry_renewal(state, reason)
    end
  end

  defp request_renewal(%{runtime_pid: pid, state_dir: state_dir} = state, material) do
    if Connection.certificate_renewal_ready?(pid) do
      task =
        Task.Supervisor.async_nolink(SecretHub.Agent.HostCredentials.Tasks, fn ->
          CertificateRenewal.renew(state_dir, material, &Connection.renew_certificate(pid, &1))
        end)

      %{state | renewal_task: task}
    else
      schedule_renewal(state, @renewal_recheck_ms)
    end
  rescue
    # Task.Supervisor raises when its bounded children are busy.
    RuntimeError -> retry_renewal(state, :renewal_task_unavailable)
  catch
    :exit, _ -> retry_renewal(state, :renewal_task_unavailable)
  end

  defp complete_renewal({:ok, material}, state) do
    Connection.use_renewed_certificate(state.runtime_pid, material)
    schedule_renewal(%{state | renewal_failures: 0}, @renewal_recheck_ms)
  end

  defp complete_renewal({:error, reason}, state), do: retry_renewal(state, reason)

  defp retry_renewal(state, reason) do
    failures = min(state.renewal_failures + 1, 8)
    delay = finalize_retry_delay_ms(failures)
    Logger.warning("Agent mTLS certificate renewal will retry", reason: safe_reason(reason))
    schedule_renewal(%{state | renewal_failures: failures}, delay)
  end

  defp schedule_renewal(%{renewal_task: nil} = state, delay) do
    cancel_timer(state.renewal_timer)

    timer =
      :erlang.start_timer(min(delay, @renewal_recheck_ms), self(), :renew_runtime_certificate)

    %{state | renewal_timer: timer}
  end

  defp schedule_renewal(state, _delay), do: state

  defp enroll_and_start_runtime(state) do
    endpoint = enrollment_endpoint(state)

    case enrollment_core_url(endpoint) do
      {:ok, enrollment_url} ->
        Logger.info(
          "Trusted Agent material missing; starting enrollment " <>
            "(core_url #{enrollment_url}, state_dir #{state.state_dir})"
        )

        enrollment_opts =
          state.enrollment_opts
          |> Keyword.put(:core_url, enrollment_url)
          |> Keyword.put(:storage_dir, state.state_dir)

        case Enrollment.enroll(enrollment_opts) do
          {:ok, _enrolled} ->
            report_endpoint_success(endpoint)

            start_persisted_runtime(plan_start(state.state_dir), %{
              state
              | enrollment_retry_count: 0
            })

          {:error, {:enrollment_rejected, _payload} = reason} ->
            # An operator decision; retrying would spam new pending requests.
            report_endpoint_failure(endpoint)
            {:stop, reason, state}

          {:error, reason} ->
            report_endpoint_failure(endpoint)
            schedule_enrollment_retry(state, reason)
        end

      {:error, reason} ->
        # A misconfigured enrollment URL cannot succeed on retry.
        report_endpoint_failure(endpoint)
        {:stop, reason, state}
    end
  end

  defp schedule_enrollment_retry(state, reason) do
    retry_count = state.enrollment_retry_count + 1
    delay_ms = finalize_retry_delay_ms(retry_count)

    Logger.warning(
      "Trusted Agent enrollment failed: #{safe_reason(reason)}; " <>
        "retrying in #{delay_ms}ms (attempt #{retry_count})"
    )

    Process.send_after(self(), :enrollment_retry, delay_ms)
    {:noreply, %{state | enrollment_retry_count: retry_count}}
  end

  defp start_runtime(%IdentityStore{} = material, callback, state) do
    Logger.info("Starting trusted Agent runtime connection", agent_id: material.agent_id)
    bind_pki_identity(material.agent_id)
    configure_app_trust(material)

    callback = callback || runtime_accepted_callback(self())

    case start_runtime_process(material, callback, state.state_dir) do
      {:ok, pid} ->
        {:noreply, schedule_renewal(%{state | runtime_pid: pid}, 0)}

      {:error, {:already_started, _pid}} ->
        # The old runtime is linked to its startup coordinator and can still
        # be stopping when this coordinator is restarted.
        Process.send_after(self(), :start_runtime_retry, @finalize_retry_base_ms)
        {:noreply, state}

      {:error, reason} ->
        {:stop, reason, state}
    end
  end

  defp start_enrolled_runtime(material, callback, finalization, state) do
    Logger.info("Starting trusted Agent runtime connection", agent_id: material.agent_id)
    bind_pki_identity(material.agent_id)
    configure_app_trust(material)

    case start_runtime_process(material, callback, state.state_dir) do
      {:ok, pid} ->
        {:noreply, %{state | runtime_pid: pid, pending_finalization: finalization}}

      {:error, {:already_started, pid}} ->
        {:noreply, %{state | runtime_pid: pid, pending_finalization: finalization}}

      {:error, reason} ->
        cancel_timer(finalization.timer)
        retry = schedule_runtime_start_retry(finalization, material, callback, reason)
        {:noreply, %{state | pending_finalization: retry}}
    end
  end

  defp bind_pki_identity(agent_id) when is_binary(agent_id) and agent_id != "" do
    case Process.whereis(SecretHub.Agent.PKI.TrustBundleManager) do
      pid when is_pid(pid) ->
        try do
          SecretHub.Agent.PKI.TrustBundleManager.bind_identity(pid, agent_id)
        catch
          _, _ -> :ok
        end

      _ ->
        :ok
    end
  end

  defp bind_pki_identity(_), do: :ok

  defp start_runtime_process(material, callback, state_dir) do
    opts = trusted_connection_opts(material, callback) |> Keyword.put(:state_dir, state_dir)
    TrustedConnection.start_link(opts)
  end

  defp configure_app_trust(material) do
    if Process.whereis(CertVerifier) do
      :ok = CertVerifier.configure_trust(material.ca_chain_pem)
    end

    if Process.whereis(UDSServer) do
      UDSServer.configure_runtime(
        material.agent_id,
        Map.get(material.identity, "minimum_uds_auth_version", 1)
      )
    end

    :ok
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  defp ready_runtime_plan(state_dir, material) do
    with :ok <- validate_connect_info(material.connect_info),
         :ok <- CertificateRenewal.validate_persisted(state_dir, material) do
      case load_pending_token(state_dir, material.identity["enrollment_id"]) do
        {:ok, pending} -> {:ok, :ready_for_runtime, material, pending}
        {:error, :missing_pending_token} -> {:ok, :ready_for_runtime, material}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp validate_connect_info(info) do
    with endpoint when is_binary(endpoint) <- info["trusted_websocket_endpoint"],
         {:ok, %URI{scheme: "wss", host: host, port: port, userinfo: nil}} <- URI.new(endpoint),
         true <- binary_present?(host) and (is_nil(port) or port in 1..65_535),
         server_name = info["expected_core_server_name"],
         true <- is_nil(server_name) or binary_present?(server_name) do
      :ok
    else
      _ -> {:error, :invalid_trusted_material}
    end
  end

  defp pending_finalization(core_url, pending, connect_info) do
    timeout_ms = connect_timeout_ms(connect_info)
    timer = Process.send_after(self(), :runtime_accept_timeout, timeout_ms)

    %{
      core_url: core_url,
      pending: pending,
      timer: timer,
      timeout_ms: timeout_ms,
      phase: :waiting_for_runtime,
      retry_count: 0
    }
  end

  defp schedule_runtime_accept_timeout(finalization) do
    %{
      finalization
      | phase: :waiting_for_runtime,
        timer: Process.send_after(self(), :runtime_accept_timeout, finalization.timeout_ms)
    }
  end

  defp finalize_success(core_url, pending, state_dir) do
    case Enrollment.finalize_success(core_url, pending, state_dir) do
      {:ok, _finalized} ->
        :ok

      {:error, reason} ->
        Logger.error(
          "Failed to finalize trusted Agent enrollment " <>
            "#{pending["enrollment_id"]}: #{safe_reason(reason)}"
        )

        {:error, reason}
    end
  end

  defp schedule_finalize_success_retry(finalization, reason) do
    retry_count = Map.get(finalization, :retry_count, 0) + 1
    delay_ms = finalize_retry_delay_ms(retry_count)

    Logger.warning(
      "Retrying trusted Agent enrollment finalization " <>
        "(enrollment #{finalization.pending["enrollment_id"]}, " <>
        "attempt #{retry_count}, in #{delay_ms}ms): #{safe_reason(reason)}"
    )

    %{
      finalization
      | phase: :finalize_success_retry,
        retry_count: retry_count,
        timer: Process.send_after(self(), :runtime_finalize_success_retry, delay_ms)
    }
  end

  defp finalize_retry_delay_ms(retry_count) do
    exponent = min(max(retry_count - 1, 0), 6)
    min(@finalize_retry_base_ms * Integer.pow(2, exponent), @finalize_retry_max_ms)
  end

  defp schedule_runtime_start_retry(finalization, material, callback, reason) do
    retry_count = Map.get(finalization, :retry_count, 0) + 1
    delay_ms = finalize_retry_delay_ms(retry_count)

    Logger.warning(
      "Retrying trusted Agent runtime start " <>
        "(enrollment #{finalization.pending["enrollment_id"]}, " <>
        "attempt #{retry_count}, in #{delay_ms}ms): #{safe_reason(reason)}"
    )

    Map.merge(finalization, %{
      material: material,
      callback: callback,
      phase: :runtime_start_retry,
      retry_count: retry_count,
      last_start_error: reason,
      timer: Process.send_after(self(), :runtime_start_retry, delay_ms)
    })
  end

  defp load_pending_token(state_dir, enrollment_id) do
    path = Path.join(state_dir, "pending.json")

    case File.lstat(path) do
      {:error, :enoent} ->
        {:error, :missing_pending_token}

      {:ok, %{type: :regular, mode: mode, size: size}}
      when Bitwise.band(mode, 0o777) == 0o600 and size in 1..65_536 ->
        with {:ok, data} <- File.read(path),
             {:ok, %{"enrollment_id" => ^enrollment_id, "pending_token" => token} = pending} <-
               Jason.decode(data),
             true <- binary_present?(enrollment_id) and binary_present?(token),
             url = pending["enrollment_core_url"],
             true <-
               is_nil(url) or
                 (binary_present?(url) and match?({:ok, _}, enrollment_core_url(url))) do
          {:ok, pending}
        else
          _ -> {:error, :invalid_pending_token}
        end

      _ ->
        {:error, :invalid_pending_token}
    end
  end

  defp pending_enrollment_core_url(pending, state) do
    case Map.get(pending, "enrollment_core_url") || Map.get(pending, :enrollment_core_url) do
      core_url when is_binary(core_url) and core_url != "" -> enrollment_core_url(core_url)
      _missing -> state |> enrollment_endpoint() |> enrollment_core_url()
    end
  end

  defp enrollment_endpoint(state) do
    case endpoint_manager_next_endpoint() do
      {:ok, endpoint} -> endpoint
      {:error, _reason} -> state.core_url
    end
  end

  defp endpoint_manager_next_endpoint do
    if Process.whereis(EndpointManager) do
      EndpointManager.get_next_endpoint()
    else
      {:error, :endpoint_manager_not_started}
    end
  catch
    :exit, _reason -> {:error, :endpoint_manager_unavailable}
  end

  defp report_endpoint_success(endpoint) do
    if Process.whereis(EndpointManager), do: EndpointManager.report_success(endpoint)
    :ok
  catch
    :exit, _reason -> :ok
  end

  defp report_endpoint_failure(endpoint) do
    if Process.whereis(EndpointManager), do: EndpointManager.report_failure(endpoint)
    :ok
  catch
    :exit, _reason -> :ok
  end

  defp connect_timeout_ms(connect_info) do
    case Map.get(connect_info, "connect_timeout_ms") || Map.get(connect_info, :connect_timeout_ms) do
      timeout when is_integer(timeout) and timeout > 0 -> timeout
      timeout when is_binary(timeout) -> parse_positive_integer(timeout)
      _other -> @default_connect_timeout_ms
    end
  end

  defp parse_positive_integer(timeout) do
    case Integer.parse(timeout) do
      {value, ""} when value > 0 -> value
      _invalid -> @default_connect_timeout_ms
    end
  end

  defp cancel_timer(timer) when is_reference(timer) do
    Process.cancel_timer(timer)
    :ok
  end

  defp cancel_timer(_timer), do: :ok

  defp binary_present?(value), do: is_binary(value) and value != ""

  defp default_state_dir do
    System.get_env(
      "SECRET_HUB_AGENT_STATE_DIR",
      Application.get_env(:secrethub_agent, :state_dir)
    ) ||
      Path.expand(@default_state_dir)
  end

  defp safe_reason(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp safe_reason({kind, _}) when is_atom(kind), do: Atom.to_string(kind)
  defp safe_reason(_), do: "runtime_unavailable"
end
