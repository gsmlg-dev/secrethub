defmodule SecretHub.Agent.Kubernetes.MountAudit do
  @moduledoc false

  use GenServer, restart: :temporary

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.Kubernetes.{Mount, Transport}

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  def call(pid, action, deadline) do
    case deadline - System.monotonic_time(:millisecond) do
      left when left > 0 -> GenServer.call(pid, action, left)
      _ -> {:error, :timeout}
    end
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, _ -> {:error, :audit_unavailable}
  end

  @impl true
  def init(opts) do
    owner = Keyword.fetch!(opts, :owner)
    monitor = Process.monitor(owner)
    journal = Keyword.fetch!(opts, :journal)
    deadline = Keyword.fetch!(opts, :deadline)

    timer =
      Process.send_after(
        self(),
        :deadline,
        max(deadline - System.monotonic_time(:millisecond), 0)
      )

    attrs = %{
      schema_version: 3,
      operation: "read",
      cache_status: "none",
      principal_type: "kubernetes_workload",
      identity_status: "unverified",
      attribution: "none",
      agent_id: Keyword.fetch!(opts, :agent_id),
      client_correlation_id: Ecto.UUID.generate(),
      outcome: "unknown",
      reason_code: "none"
    }

    :telemetry.execute(
      [:secrethub, :agent, :kubernetes, :mount, :change],
      %{in_flight_delta: 1},
      %{}
    )

    {:ok,
     %{
       owner: owner,
       monitor: monitor,
       journal: journal,
       timer: timer,
       deadline: deadline,
       transport: Keyword.fetch!(opts, :transport),
       started: Keyword.fetch!(opts, :started),
       attrs: attrs,
       rows: [],
       sending?: false
     }}
  end

  @impl true
  def handle_call({:reserve, paths}, _from, %{rows: []} = state) do
    {result, rows} =
      Enum.reduce_while(paths, {:ok, []}, fn path, {:ok, rows} ->
        case admit_path(state, path) do
          {:ok, ids} -> {:cont, {:ok, [%{ids: ids, path: path, stage: :reserved} | rows]}}
          {:error, reason} -> {:halt, {{:error, reason}, rows}}
        end
      end)

    {:reply, result, %{state | rows: Enum.reverse(rows)}}
  end

  def handle_call({:verified, assertion}, _from, state) do
    attrs =
      Map.merge(state.attrs, %{
        identity_status: "verified",
        attribution: "agent_kubernetes",
        cluster_id: assertion["cluster_id"],
        node_uid: assertion["node_uid"],
        kubernetes_namespace: assertion["namespace"],
        service_account_uid: assertion["service_account_uid"],
        pod_uid: assertion["pod_uid"]
      })

    {:reply, :ok, %{state | attrs: attrs}}
  end

  def handle_call({:attempt, path}, _from, state) do
    %{stage: :reserved, ids: ids} = row = row_for(state.rows, path)

    case Journal.append(ids.reservation, observation(state, row, "attempt"), state.journal) do
      {:ok, _} -> {:reply, {:ok, ids}, update_row(state, path, %{stage: :attempted})}
      {:error, _} -> {:reply, {:error, :audit_unavailable}, state}
    end
  end

  def handle_call({:fetched, path, evidence}, _from, state) do
    %{stage: :attempted} = row_for(state.rows, path)
    {:reply, :ok, update_row(state, path, %{stage: :fetched, evidence: evidence})}
  end

  def handle_call(:prepare, _from, state) do
    result =
      Enum.reduce_while(state.rows, :ok, fn %{stage: :fetched, ids: ids} = row, :ok ->
        attrs = observation(state, row, "release_intent")

        case append_intent(state, ids.reservation, attrs) do
          {:ok, _} -> {:cont, :ok}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)

    {:reply, result, state}
  end

  def handle_call(:sending, _from, state), do: {:reply, :ok, %{state | sending?: true}}

  def handle_call({:finish, result}, _from, state) do
    status = finish(state, result)
    {:stop, :normal, status, state}
  end

  @impl true
  def handle_info(
        {:DOWN, ref, :process, owner, :normal},
        %{monitor: ref, owner: owner, sending?: true, transport: transport} = state
      )
      when not is_nil(transport) do
    # The RPC callback may finish before Cowboy has emitted the queued trailers.
    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, owner, _}, %{monitor: ref, owner: owner} = state) do
    if state.sending?, do: Transport.reset(state.transport)
    finish(state, {:error, :connection_closed})
    {:stop, :normal, state}
  end

  def handle_info({:provider_transport_finished, result}, %{sending?: true} = state) do
    persist_transport(state, result)
    {:stop, :normal, state}
  end

  def handle_info(:deadline, state) do
    if state.sending?, do: Transport.reset(state.transport)
    Process.exit(state.owner, :shutdown)
    persist_transport(state, {:error, :timeout})
    {:stop, :normal, state}
  end

  @impl true
  def terminate(_, state) do
    Process.cancel_timer(state.timer)

    :telemetry.execute(
      [:secrethub, :agent, :kubernetes, :mount, :change],
      %{in_flight_delta: -1},
      %{}
    )
  end

  defp admit_path(state, path) do
    before_deadline(state, fn ->
      Journal.admit(Map.put(state.attrs, :secret_path, path), state.journal)
    end)
  end

  defp append_intent(state, reservation, attrs) do
    before_deadline(state, fn -> Journal.append(reservation, attrs, state.journal) end)
  end

  defp before_deadline(%{deadline: deadline}, action) do
    if System.monotonic_time(:millisecond) < deadline do
      case action.() do
        {:ok, _} = result -> result
        {:error, _} -> {:error, :audit_unavailable}
      end
    else
      {:error, :timeout}
    end
  end

  defp persist_transport(state, result) do
    audit = finish(state, result)
    Mount.transport_observation(state.started, if(audit == :ok, do: result, else: audit))
  end

  defp finish(state, :ok) do
    events =
      Enum.map(state.rows, fn row ->
        attrs =
          state
          |> observation(row, "response_sent")
          |> Map.merge(%{outcome: "success", reason_code: "allowed"})

        {row.ids.reservation, attrs}
      end)

    case Journal.finish_workload_batch(events, state.journal) do
      :ok -> :ok
      {:error, _} -> {:error, :audit_unavailable}
    end
  end

  defp finish(state, {:error, _} = result) do
    Enum.reduce(state.rows, :ok, fn row, status ->
      case settle(state, row, result) do
        :ok -> status
        {:error, _} -> {:error, :audit_unavailable}
      end
    end)
  end

  defp settle(state, %{stage: :fetched} = row, {:error, _reason}) do
    reason = if state.sending?, do: :transport_error, else: :projection_aborted
    terminal(state, row, "response_failed", "error", reason)
  end

  defp settle(state, %{stage: :attempted} = row, {:error, reason}) do
    terminal(state, row, "response_failed", "error", reason)
  end

  defp settle(%{attrs: %{identity_status: "unverified"}} = state, row, {:error, reason}) do
    terminal(state, row, "rejected", "error", reason)
  end

  defp settle(state, %{stage: :reserved, ids: ids}, {:error, _reason}) do
    Journal.release(ids.reservation, state.journal)
  end

  defp terminal(state, row, phase, outcome, reason) do
    attrs =
      observation(state, row, phase)
      |> Map.merge(%{outcome: outcome, reason_code: Atom.to_string(reason)})

    case Journal.finish(row.ids.reservation, attrs, state.journal) do
      {:ok, _} ->
        :ok

      {:error, _} = error ->
        Journal.release(row.ids.reservation, state.journal)
        error
    end
  end

  defp observation(state, row, phase) do
    state.attrs
    |> Map.merge(Map.get(row, :evidence, %{}))
    |> Map.merge(%{secret_path: row.path, phase: phase})
  end

  defp row_for(rows, path), do: Enum.find(rows, &(&1.path == path))

  defp update_row(state, path, changes),
    do: %{
      state
      | rows: Enum.map(state.rows, &if(&1.path == path, do: Map.merge(&1, changes), else: &1))
    }
end
