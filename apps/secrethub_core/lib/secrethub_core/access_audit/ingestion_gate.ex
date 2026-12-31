defmodule SecretHub.Core.AccessAudit.IngestionGate do
  @moduledoc """
  Admit one Agent upload per Core node before it can borrow a database connection.

  Only callers and monitor references enter the bounded FIFO. The caller runs
  its own authorization, transaction and acknowledgement. The database locks
  still serialize writers across nodes and gate restarts. A timeout applies to
  admission only. An admitted transaction must finish before releasing its slot.
  """
  use GenServer
  alias SecretHub.Core.CredentialTimings

  # The same runtime channel also handles online reads while the Agent retries busy uploads.
  @wait_ms 75
  @max_waiters 32

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @doc "Runs the caller's function with admission, or returns :busy for a retry."
  def run(fun, server \\ __MODULE__, timeout \\ @wait_ms) when is_function(fun, 0) do
    case GenServer.whereis(server) do
      nil -> :busy
      pid -> with_slot(pid, make_ref(), timeout, fun)
    end
  end

  defp with_slot(pid, token, timeout, fun) do
    case CredentialTimings.admission(fn -> acquire(pid, token, timeout) end) do
      :ok -> fun.()
      :busy -> :busy
    end
  after
    # A timed-out call can race with a grant. Always cancel the same token
    # on the original PID, including when a channel process stays alive.
    GenServer.cast(pid, {:release, token})
  end

  defp acquire(pid, token, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    result = GenServer.call(pid, {:acquire, token}, timeout)
    if System.monotonic_time(:millisecond) < deadline, do: result, else: :busy
  catch
    :exit, _ -> :busy
  end

  @impl true
  def init(opts) do
    {:ok, %{owner: nil, waiting: [], limit: Keyword.get(opts, :max_waiters, @max_waiters)}}
  end

  @impl true
  def handle_call({:acquire, token}, {pid, _} = from, state) do
    if state.owner != nil and length(state.waiting) >= state.limit do
      {:reply, :busy, state}
    else
      entry = %{from: from, token: token, monitor: Process.monitor(pid)}
      {:noreply, grant(%{state | waiting: state.waiting ++ [entry]})}
    end
  end

  @impl true
  def handle_cast({:release, token}, state) do
    {:noreply, remove(state, &(&1.token == token))}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _, _}, state) do
    {:noreply, remove(state, &(&1.monitor == ref))}
  end

  defp remove(%{owner: nil} = state, _match), do: state

  defp remove(state, match) do
    if match.(state.owner) do
      Process.demonitor(state.owner.monitor, [:flush])
      grant(%{state | owner: nil})
    else
      {removed, remaining} = Enum.split_with(state.waiting, match)
      Enum.each(removed, &Process.demonitor(&1.monitor, [:flush]))
      %{state | waiting: remaining}
    end
  end

  defp grant(%{owner: nil, waiting: [entry | rest]} = state) do
    GenServer.reply(entry.from, :ok)
    %{state | owner: entry, waiting: rest}
  end

  defp grant(state), do: state
end
