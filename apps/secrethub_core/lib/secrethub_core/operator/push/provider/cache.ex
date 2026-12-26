defmodule SecretHub.Core.Operator.Push.Provider.Cache do
  @moduledoc """
  One short-lived bearer per configured platform. Serialize refreshes so an
  outbox burst cannot generate a fresh APNs JWT on each delivery.
  """
  use GenServer
  alias SecretHub.Core.Operator.Push.Provider.Credentials

  def start_link(_opts), do: GenServer.start_link(__MODULE__, %{}, name: __MODULE__)
  def get(config), do: GenServer.call(__MODULE__, {:get, config}, 10_000)
  def expire(config), do: GenServer.call(__MODULE__, {:expire, config.mode}, 10_000)

  @impl true
  def init(state) do
    Process.flag(:sensitive, true)
    {:ok, state}
  end

  @impl true
  def handle_call({:expire, mode}, _, state), do: {:reply, :retry, Map.delete(state, mode)}

  def handle_call({:get, config}, _, state) do
    now = System.system_time(:second)

    case Map.get(state, config.mode) do
      {^config, issued_at, expires_at, bearer} when now >= issued_at and now < expires_at ->
        {:reply, {:ok, bearer}, state}

      _ ->
        case Credentials.issue(config, now) do
          {:ok, bearer, ttl} ->
            {:reply, {:ok, bearer}, Map.put(state, config.mode, {config, now, now + ttl, bearer})}

          failure ->
            {:reply, failure, Map.delete(state, config.mode)}
        end
    end
  end

  # A bounded stream that trips the limit may signal after abort returned.
  # Never forward stream contents or transport failure messages to Logger.
  @impl true
  def handle_info({:stream_error, _pid, _reason}, state), do: {:noreply, state}
  def handle_info({:stream_chunk, _pid, _chunk, _ack}, state), do: {:noreply, state}
  def handle_info({:stream_end, _pid}, state), do: {:noreply, state}

  @impl true
  def format_status(status), do: %{status | state: :redacted}
end
