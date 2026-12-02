defmodule SecretHub.Agent.Kubernetes.ProviderSocket do
  @moduledoc false

  use GenServer

  alias SecretHub.Agent.Kubernetes.{Endpoint, Profile, Transport}

  @socket_path "/run/secrethub-csi-providers/secrethub.sock"
  @listener inspect(Endpoint)
  @request_size 136 * 1024

  def socket_path, do: @socket_path
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  def profile do
    GenServer.call(__MODULE__, :profile, 250)
  catch
    :exit, _ -> nil
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    path = Keyword.get(opts, :socket_path, socket_path())

    with :ok <- stop_orphan(path),
         :ok <- check_path(path),
         :ok <- Transport.init_registry(),
         {:ok, pid, :undefined} <- listen(path),
         :ok <- secure_listener(path) do
      ref = Process.monitor(pid)
      {:ok, %{path: path, listener: pid, ref: ref, settings: Keyword.fetch!(opts, :profile)}}
    else
      {:error, reason} -> {:stop, {:provider_socket_unavailable, reason}}
    end
  end

  @impl true
  def handle_call(:profile, _from, state) do
    profile =
      case Profile.new(state.settings) do
        {:ok, profile} -> profile
        {:error, _} -> nil
      end

    {:reply, profile, state}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, pid, _}, %{ref: ref, listener: pid} = state) do
    {:stop, :provider_listener_stopped, state}
  end

  @impl true
  def terminate(_, state) do
    if Process.alive?(state.listener), do: GRPC.Server.stop_endpoint(Endpoint)
    :ok
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  @doc false
  def log_exception?(_exception), do: false

  defp listen(path) do
    GRPC.Server.start_endpoint(Endpoint, 0,
      max_body_size: @request_size,
      exception_log_filter: {__MODULE__, :log_exception?},
      adapter_opts: [
        ip: {:local, path},
        protocols: [:http2],
        stream_handlers: [Transport, :grpc_stream_h],
        idle_timeout: 30_000,
        num_acceptors: 4,
        max_connections: 32,
        max_concurrent_streams: 16,
        max_stream_buffer_size: 1024 * 1024,
        max_connection_buffer_size: 2 * 1024 * 1024,
        send_timeout: 2_000
      ]
    )
  end

  defp secure_listener(path) do
    set_mode = fn _socket -> File.chmod(path, 0o600) end
    options = :ranch.get_transport_options(@listener)

    with :ok <- set_mode.(nil),
         :ok <-
           :ranch.set_transport_options(
             @listener,
             Map.put(options, :post_listen_callback, set_mode)
           ) do
      :ok
    else
      error ->
        GRPC.Server.stop_endpoint(Endpoint)
        error
    end
  end

  # Manually started Ranch listeners are monitored by this Agent child. A
  # brutally terminated owner may leave one behind in the same BEAM instance.
  defp stop_orphan(path) do
    case :ranch.get_addr(@listener) do
      {:local, ^path} -> GRPC.Server.stop_endpoint(Endpoint)
      _ -> {:error, :address_in_use}
    end
  catch
    :error, :badarg -> :ok
  end

  defp check_path(path) do
    case File.lstat(path) do
      {:error, :enoent} -> :ok
      {:ok, %File.Stat{type: :other, mode: mode}} -> check_stale(path, mode)
      _ -> {:error, :unsafe_socket_path}
    end
  end

  defp check_stale(path, mode) when Bitwise.band(mode, 0o170000) == 0o140000 do
    case :gen_tcp.connect({:local, path}, 0, [:binary, active: false], 250) do
      {:ok, socket} ->
        :gen_tcp.close(socket)
        {:error, :address_in_use}

      {:error, :econnrefused} ->
        :ok

      {:error, :eacces} ->
        check_kernel_socket(path)

      {:error, _} ->
        {:error, :unsafe_socket_path}
    end
  end

  defp check_stale(_, _), do: {:error, :unsafe_socket_path}

  # An old DynamicUser inode may have mode 0600 and a different UID.
  # Refuse to replace it if a current kernel socket still uses this path.
  defp check_kernel_socket(path) do
    case File.read("/proc/net/unix") do
      {:ok, bytes} ->
        if Enum.any?(:binary.split(bytes, "\n", [:global]), &String.ends_with?(&1, " " <> path)),
          do: {:error, :address_in_use},
          else: :ok

      _ ->
        {:error, :unsafe_socket_path}
    end
  end
end
