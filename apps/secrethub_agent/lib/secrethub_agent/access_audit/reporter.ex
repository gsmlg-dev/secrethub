defmodule SecretHub.Agent.AccessAudit.Reporter do
  @moduledoc "One bounded authenticated batch at a time; only explicit committed IDs are acknowledged."
  use GenServer
  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.Connection
  alias SecretHub.Shared.AccessAudit.Telemetry

  # Keep a hot journal moving without monopolizing the shared channel.
  @upload_limit 32
  @drain_interval 50
  @heartbeat 5_000
  @check_interval 250
  @quiet_interval 1_250

  def start_link(opts \\ []),
    do: GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))

  @impl true
  def init(opts) do
    send(self(), :upload)

    {:ok,
     %{
       journal: Keyword.get(opts, :journal, Journal),
       submit: Keyword.get(opts, :submit, &Connection.submit_audit_batch/1),
       kubernetes_audit_capable?:
         Keyword.get(opts, :kubernetes_audit_capable?, &Connection.kubernetes_audit_capable?/0),
       interval: Keyword.get(opts, :interval, @heartbeat),
       deadline: nil,
       busy_retries: 0,
       retries: 0
     }}
  end

  @impl true
  def handle_info(:timeout, %{deadline: deadline} = state) when is_integer(deadline) do
    if System.monotonic_time(:millisecond) >= deadline or
         Journal.upload_due?(@upload_limit, @quiet_interval, state.journal) do
      report(state)
    else
      wait_for_events(state)
    end
  end

  def handle_info(message, state) when message in [:timeout, :upload], do: report(state)

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  defp report(state) do
    started = System.monotonic_time(:microsecond)

    {result, mode} = upload(state, Journal.batch_through(peer_version(state), state.journal))

    Telemetry.emit(
      :upload_result,
      %{count: 1, duration_us: max(System.monotonic_time(:microsecond) - started, 0)},
      %{source: "agent", outcome: if(result == :ok, do: "success", else: "error")}
    )

    schedule(%{state | deadline: nil}, mode)
  end

  # GenServer timeouts leave just one wakeup, even after an explicit :upload.
  # A steady trickle cannot move the heartbeat deadline. Explicit long
  # intervals are used by manually driven consumers and remain fixed.
  defp schedule(%{interval: @heartbeat} = state, :watch) do
    deadline = System.monotonic_time(:millisecond) + @heartbeat
    wait_for_events(%{state | retries: 0, busy_retries: 0, deadline: deadline})
  end

  defp schedule(state, :busy) do
    retries = min(state.busy_retries + 1, 3)
    {:noreply, %{state | retries: 0, busy_retries: retries}, busy_backoff(retries)}
  end

  defp schedule(state, :error) do
    retries = min(state.retries + 1, 10)
    {:noreply, %{state | retries: retries, busy_retries: 0}, backoff(retries)}
  end

  defp schedule(state, mode) do
    delay = if mode == :drain, do: min(state.interval, @drain_interval), else: state.interval
    {:noreply, %{state | retries: 0, busy_retries: 0}, delay}
  end

  defp wait_for_events(state) do
    remaining = max(0, state.deadline - System.monotonic_time(:millisecond))
    {:noreply, state, min(@check_interval, remaining)}
  end

  defp upload(state, {:ok, pending, blocked?}) do
    events = Enum.take(pending, @upload_limit)
    reply = submit(state.submit, events)
    result = handle_reply(reply, events, state.journal)

    status =
      case {reply, result} do
        {_, :ok} when blocked? -> :unsupported
        {_, :ok} -> :healthy
        {{:error, :unsupported}, _} -> :unsupported
        {{:error, :capability_unavailable}, _} -> :unsupported
        _ -> :audit_unavailable
      end

    Journal.reporting_status(status, state.journal)
    {result, next_mode(result, reply, events, length(pending), blocked?)}
  end

  defp upload(_state, error), do: {error, :error}

  # Busy heartbeats need no expedited network retry. Continue to observe
  # newly arrived work, but do not poll a backlog the peer cannot handle.
  defp next_mode({:error, :audit_busy}, _, [], _, false), do: :watch
  defp next_mode({:error, :audit_busy}, _, [], _, true), do: :idle
  defp next_mode({:error, :audit_busy}, _, _, _, _), do: :busy
  defp next_mode({:error, _}, _, _, _, _), do: :error

  # handle_reply/3 has already checked membership and uniqueness. A partial
  # or empty acknowledgement must not drive an immediate replay loop.
  defp next_mode(:ok, {:ok, %{"accepted" => a, "duplicates" => d}}, events, count, blocked?) do
    cond do
      length(a) + length(d) != length(events) -> :idle
      count > @upload_limit -> :drain
      blocked? -> :idle
      true -> :watch
    end
  end

  defp next_mode(:ok, _, _, _, _), do: :idle

  defp peer_version(state) do
    if state.kubernetes_audit_capable?.() == true, do: 3, else: 2
  rescue
    _ -> 2
  catch
    :exit, _ -> 2
  end

  defp submit(fun, events) do
    fun.(events)
  rescue
    _ -> {:error, :audit_unavailable}
  catch
    _, _ -> {:error, :audit_unavailable}
  end

  defp handle_reply({:ok, %{"accepted" => accepted, "duplicates" => duplicates}}, events, journal)
       when is_list(accepted) and is_list(duplicates) do
    ids = accepted ++ duplicates
    submitted = MapSet.new(events, & &1["event_id"])

    if length(ids) == length(Enum.uniq(ids)) and Enum.all?(ids, &MapSet.member?(submitted, &1)) do
      Journal.acknowledge(ids, journal)
    else
      {:error, :invalid_acknowledgement}
    end
  end

  defp handle_reply({:error, %{"reason" => reason}}, events, journal)
       when reason in ~w(invalid_event unsupported_schema event_conflict outside_retention) and
              events != [] do
    # Core rejects a batch atomically. Preserve every unaccepted original envelope.
    Journal.quarantine(Enum.map(events, & &1["event_id"]), reason, journal)
  end

  defp handle_reply({:error, %{"reason" => "audit_busy"}}, _, _), do: {:error, :audit_busy}
  defp handle_reply(_, _, _), do: {:error, :audit_unavailable}

  # Admission pressure is transient. Desynchronize retries across Agents
  # without letting a few busy replies cause a minute of journal lag.
  defp busy_backoff(retries) do
    base = 100 * Integer.pow(2, retries - 1)
    base + :rand.uniform(base)
  end

  defp backoff(retries) do
    cap = min(1_000 * Integer.pow(2, retries), 60_000)
    max(100, round(cap * (0.75 + :rand.uniform() * 0.25)))
  end
end
