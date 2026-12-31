defmodule SecretHub.Agent.AccessAudit.Reporter do
  @moduledoc "One bounded authenticated batch at a time; only explicit committed IDs are acknowledged."
  use GenServer
  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.Connection
  alias SecretHub.Shared.AccessAudit.Telemetry

  # Keep a hot journal moving without monopolizing the shared channel.
  @upload_limit 32
  @drain_interval 50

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
       interval: Keyword.get(opts, :interval, 5_000),
       retries: 0
     }}
  end

  @impl true
  def handle_info(:upload, state) do
    started = System.monotonic_time(:microsecond)

    {result, drain?} = upload(state, Journal.batch_through(peer_version(state), state.journal))

    Telemetry.emit(
      :upload_result,
      %{count: 1, duration_us: max(System.monotonic_time(:microsecond) - started, 0)},
      %{source: "agent", outcome: if(result == :ok, do: "success", else: "error")}
    )

    retries = if result == :ok, do: 0, else: min(state.retries + 1, 10)

    delay =
      cond do
        retries > 0 -> backoff(retries)
        drain? -> min(state.interval, @drain_interval)
        true -> state.interval
      end

    Process.send_after(self(), :upload, delay)
    {:noreply, %{state | retries: retries}}
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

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
    {result, length(pending) > @upload_limit and fully_acknowledged?(reply, events, result)}
  end

  defp upload(_state, error), do: {error, false}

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

  # handle_reply/3 has already checked membership and uniqueness. A partial
  # or empty acknowledgement must not drive an immediate replay loop.
  defp fully_acknowledged?({:ok, %{"accepted" => a, "duplicates" => d}}, events, :ok),
    do: length(a) + length(d) == length(events)

  defp fully_acknowledged?(_, _, _), do: false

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

  defp handle_reply(_, _, _), do: {:error, :audit_unavailable}

  defp backoff(retries) do
    cap = min(1_000 * Integer.pow(2, retries), 60_000)
    max(100, round(cap * (0.75 + :rand.uniform() * 0.25)))
  end
end
