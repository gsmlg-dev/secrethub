defmodule SecretHub.Core.AccessAudit.IngestionGate do
  @moduledoc """
  Bound Agent work before database checkout, using separate read and upload queues.

  Only callers and monitor references enter the bounded FIFO. The caller runs
  its own authorization, transaction and acknowledgement. The database locks
  still serialize writers across nodes and gate restarts. A timeout applies to
  admission only. An admitted transaction must finish before releasing its slot.
  """
  use GenServer
  alias SecretHub.Core.CredentialTimings
  alias SecretHub.Core.Repo

  # The same runtime channel also handles online reads while the Agent retries busy uploads.
  @wait_ms 75
  @max_waiters 32
  @read_server SecretHub.Core.CredentialReadGate

  # Overlap identity and policy queries while one read owns the signature chain.
  # Leave pool capacity for uploads and other APIs where possible.
  def read_child do
    pool = Keyword.get(Repo.config(), :pool_size, 10)
    slots = min(4, max(1, pool - 2))

    Supervisor.child_spec({__MODULE__, name: @read_server, slots: slots, max_waiters: 64},
      id: @read_server
    )
  end

  def read(fun), do: run(fun, @read_server, 4_000)

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @doc "Runs the caller's function with admission, or returns :busy for a retry."
  def run(fun, server \\ __MODULE__, timeout \\ @wait_ms) when is_function(fun, 0) do
    case GenServer.whereis(server) do
      nil -> :busy
      pid -> with_slot(pid, make_ref(), timeout, fun, server)
    end
  end

  defp with_slot(pid, token, timeout, fun, server) do
    stage = if server == @read_server, do: :read_admission, else: :batch_admission

    case CredentialTimings.admission(stage, fn -> acquire(pid, token, timeout) end) do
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
    {:ok,
     %{
       owners: [],
       slots: Keyword.get(opts, :slots, 1),
       waiting: [],
       limit: Keyword.get(opts, :max_waiters, @max_waiters)
     }}
  end

  @impl true
  def handle_call({:acquire, token}, {pid, _} = from, state) do
    if length(state.owners) >= state.slots and length(state.waiting) >= state.limit do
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

  defp remove(state, match) do
    {owned, owners} = Enum.split_with(state.owners, match)
    {queued, waiting} = Enum.split_with(state.waiting, match)
    Enum.each(owned ++ queued, &Process.demonitor(&1.monitor, [:flush]))
    grant(%{state | owners: owners, waiting: waiting})
  end

  defp grant(%{waiting: [entry | rest], owners: owners, slots: slots} = state)
       when length(owners) < slots do
    GenServer.reply(entry.from, :ok)
    %{state | owners: [entry | owners], waiting: rest}
  end

  defp grant(state), do: state
end
