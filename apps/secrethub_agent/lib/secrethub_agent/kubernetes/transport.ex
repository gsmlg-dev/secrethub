defmodule SecretHub.Agent.Kubernetes.Transport do
  @moduledoc false

  @behaviour :cowboy_stream
  @table __MODULE__
  @finish_check_ms 25

  def init_registry do
    :ets.new(@table, [:named_table, :public, :set, write_concurrency: true])
    :ok
  end

  # The gRPC Cowboy adapter supplies the request worker PID in the stream payload.
  # Cowboy's stream callback owns the actual connection and HTTP/2 stream ID.
  def ticket(%GRPC.Server.Stream{payload: %{pid: request_pid}}) do
    case :ets.lookup(@table, request_pid) do
      [{^request_pid, ticket, _audit}] -> {:ok, ticket}
      _ -> {:error, :transport_error}
    end
  rescue
    ArgumentError -> {:error, :transport_error}
  end

  def watch({pid, _ref, _request}, audit) do
    if :ets.update_element(@table, pid, {3, audit}), do: :ok, else: {:error, :transport_error}
  rescue
    ArgumentError -> {:error, :transport_error}
  end

  def watch(nil, _audit), do: :ok

  def reset(nil), do: :ok

  def reset({_pid, ref, request}) do
    :cowboy_req.cast({__MODULE__, :reset, ref}, request)
  end

  @impl true
  def init(stream_id, request, opts) do
    {commands, inner} = :cowboy_stream.init(stream_id, request, opts)
    ticket = register(commands, request)
    {commands, %{inner: inner, ticket: ticket, successful_trailers?: false, finish_timer: nil}}
  end

  @impl true
  def data(stream_id, finished, bytes, state) do
    stream_state(:cowboy_stream.data(stream_id, finished, bytes, state.inner), state)
  end

  @impl true
  def info(_stream_id, {__MODULE__, :reset, ref}, %{ticket: {_, ref, _}} = state) do
    {[{:internal_error, :secrethub_provider_reset, ~c"SecretHub provider request aborted"}],
     state}
  end

  def info(_stream_id, {__MODULE__, :check_finish, ref}, %{ticket: {_, ref, _}} = state) do
    # Cowboy keeps a stopped stream open while terminal frames are queued.
    # The pinned handler can miss the final stop when a later WINDOW_UPDATE
    # flushes trailers. Reapplying :stop asks Cowboy to check for normal closure.
    {[:stop], %{state | finish_timer: schedule_finish_check(state.ticket)}}
  end

  def info(stream_id, message, state) do
    stream_state(:cowboy_stream.info(stream_id, message, state.inner), state)
  end

  @impl true
  def terminate(stream_id, reason, state) do
    if state.finish_timer, do: Process.cancel_timer(state.finish_timer)
    settle(state.ticket, reason == :normal and state.successful_trailers?)
    :cowboy_stream.terminate(stream_id, reason, state.inner)
  end

  @impl true
  defdelegate early_error(stream_id, reason, request, response, opts), to: :cowboy_stream

  defp register(commands, request) do
    with {:spawn, pid, _shutdown} <- Enum.find(commands, &match?({:spawn, _, _}, &1)) do
      # Only the routing data used by cowboy_req:cast/2 survives the callback.
      ticket = {pid, make_ref(), Map.take(request, [:pid, :streamid])}
      :ets.insert(@table, {pid, ticket, nil})
      ticket
    end
  end

  defp stream_state({commands, inner}, state) do
    observed =
      state.successful_trailers? or
        Enum.any?(commands, &match?({:trailers, %{"grpc-status" => "0"}}, &1))

    timer =
      if observed and not state.successful_trailers? and watched?(state.ticket),
        do: schedule_finish_check(state.ticket),
        else: state.finish_timer

    {commands, %{state | inner: inner, successful_trailers?: observed, finish_timer: timer}}
  end

  defp watched?(nil), do: false

  defp watched?({pid, _, _}) do
    case :ets.lookup(@table, pid) do
      [{^pid, _, audit}] -> is_pid(audit)
      _ -> false
    end
  rescue
    ArgumentError -> false
  end

  defp schedule_finish_check({_pid, ref, %{streamid: id}}) do
    Process.send_after(self(), {{self(), id}, {__MODULE__, :check_finish, ref}}, @finish_check_ms)
  end

  defp settle(nil, _successful?), do: :ok

  defp settle({pid, _, _}, successful?) do
    case :ets.take(@table, pid) do
      [{^pid, _, audit}] when is_pid(audit) ->
        result = if successful?, do: :ok, else: {:error, :transport_error}
        send(audit, {:provider_transport_finished, result})

      _ ->
        :ok
    end
  rescue
    ArgumentError -> :ok
  end
end
