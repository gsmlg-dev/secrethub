defmodule SecretHub.Agent.HostCredentials.Provider do
  @moduledoc """
  systemd `LoadCredential=` provider sockets.

  Each configured endpoint is a separate AF_UNIX stream socket mapped to
  exactly one credential binding ID and response field; callers cannot select
  another entry or a source path. systemd (PID 1) connects, reads the raw
  credential bytes until EOF, and passes a copy to the service.

  * Peers are restricted by kernel credentials (`SO_PEERCRED`) to the allowed
    UIDs, by default only root (the service manager).
  * When `units` is configured, the unit name systemd encodes in its abstract
    client address must be listed. It is routing metadata checked in addition
    to the peer UID, never as proof of identity on its own.
  * Every acquisition is a fresh, audited Core decision through the same path
    as local reads. On any failure nothing is written: systemd then sees an
    empty credential, which the mandatory `secrethub-exec --credential` main
    launcher refuses. Error text is never sent as credential data.

  Configuration (`SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS` names a JSON file
  containing only identifiers, never values):

      {"socket_dir": "/run/secrethub-credentials",
       "allowed_uids": [0],
       "providers": {"db-password": {"entry_id": "<uuid>", "field": "value",
                                      "units": ["billing.service"]}}}

  Fields `http_basic` and `http_proxy` create compare-only authentication
  endpoints with the corresponding fixed mode. They accept a bounded JSON line
  and return only `allow`, `deny` or `unavailable`, followed by LF and EOF. They
  cannot carry a systemd unit selector or return the bound verifier. At most two
  requests run per HTTP endpoint and four run across all HTTP endpoints.
  """
  use GenServer
  require Logger

  alias SecretHub.Agent.HostCredentials.{HTTPAuth, LocalAPI}
  alias SecretHub.Agent.SSH.{Identity, SocketPath}
  alias SecretHub.Agent.UDSServer
  alias SecretHub.Shared.HostCredentials, as: Contract

  @name ~r/\A[A-Za-z0-9_.-]{1,64}\z/
  @acceptors 4
  @http_acceptors 2
  @http_concurrency 4

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @doc "Whether the configured provider listeners have finished starting."
  def ready?(timeout \\ 250) do
    GenServer.call(__MODULE__, :ready, timeout)
  catch
    :exit, _ -> false
  end

  @doc "Parses and validates provider configuration JSON."
  def parse_config(json) do
    with {:ok, %{"socket_dir" => dir, "providers" => providers} = config}
         when is_binary(dir) and is_map(providers) <- Jason.decode(json),
         true <- String.starts_with?(dir, "/") and byte_size(dir) <= 64,
         {:ok, uids} <- uids(Map.get(config, "allowed_uids", [0])),
         {:ok, endpoints} <- endpoints(providers) do
      {:ok, %{socket_dir: dir, allowed_uids: uids, endpoints: endpoints}}
    else
      {:error, reason} when is_binary(reason) -> {:error, reason}
      _ -> {:error, "invalid credential provider configuration"}
    end
  end

  defp uids(list) when is_list(list) and list != [] do
    if Enum.all?(list, &(is_integer(&1) and &1 >= 0)),
      do: {:ok, list},
      else: {:error, "allowed_uids must be non-negative integers"}
  end

  defp uids(_), do: {:error, "allowed_uids must be a non-empty list"}

  defp endpoints(providers) do
    Enum.reduce_while(providers, {:ok, []}, fn {name, spec}, {:ok, acc} ->
      with true <- Regex.match?(@name, name),
           %{"entry_id" => id, "field" => field} <- spec,
           true <-
             Contract.uuid?(id) and field in ["value", "username", "http_basic", "http_proxy"],
           units when is_list(units) <- Map.get(spec, "units", []),
           true <- Enum.all?(units, &(is_binary(&1) and byte_size(&1) in 1..256)),
           true <-
             not HTTPAuth.field?(field) or
               (units == [] and Enum.all?(Map.keys(spec), &(&1 in ~w(entry_id field units)))) do
        {:cont, {:ok, [%{name: name, entry_id: id, field: field, units: units} | acc]}}
      else
        _ -> {:halt, {:error, "invalid credential provider #{inspect(name)}"}}
      end
    end)
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    config = Keyword.fetch!(opts, :config)
    resolver = Keyword.get(opts, :resolver, &resolve/4)
    budget = :atomics.new(1, [])
    # Acceptors live for the listener's lifetime. They must not occupy the
    # bounded pool used by UDS requests and their Core pushes. This linked
    # supervisor also shuts every accepted connection down if the owner dies.
    {:ok, tasks} = Task.Supervisor.start_link()

    listeners = Enum.map(config.endpoints, &start_endpoint(&1, config, tasks, resolver, budget))

    {:ok, %{listeners: listeners, acceptor_supervisor: tasks}}
  rescue
    error in MatchError ->
      Logger.error("Credential provider socket unavailable")
      {:stop, {:provider_unavailable, error.term}}
  end

  @impl true
  def handle_call(:ready, _from, state) do
    ready = state.listeners != [] and Process.alive?(state.acceptor_supervisor)
    {:reply, ready, state}
  end

  @impl true
  def handle_info({:EXIT, tasks, reason}, %{acceptor_supervisor: tasks} = state),
    do: {:stop, {:acceptors_stopped, reason}, state}

  @impl true
  def terminate(_reason, state) do
    Enum.each(state.listeners, fn {listener, path, identity} ->
      :gen_tcp.close(listener)
      if identity, do: SocketPath.cleanup(path, identity), else: File.rm(path)
    end)

    if Process.alive?(state.acceptor_supervisor),
      do: Supervisor.stop(state.acceptor_supervisor, :shutdown)
  end

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)

  defp start_endpoint(endpoint, config, tasks, resolver, budget) do
    path = Path.join(config.socket_dir, endpoint.name <> ".sock")
    http? = HTTPAuth.field?(endpoint.field)
    {:ok, listener} = listen(path, http?)
    identity = if http?, do: path |> File.lstat!() |> SocketPath.identity()
    acceptors = if http?, do: @http_acceptors, else: @acceptors

    for _ <- 1..acceptors do
      {:ok, _} =
        Task.Supervisor.start_child(tasks, fn ->
          accept(listener, endpoint, config.allowed_uids, resolver, budget)
        end)
    end

    {listener, path, identity}
  end

  defp listen(path, http?) do
    File.mkdir_p!(Path.dirname(path))

    with :ok <- prepare_path(path, http?),
         {:ok, listener} <-
           :gen_tcp.listen(0, [
             :binary,
             active: false,
             packet: :raw,
             ifaddr: {:local, to_charlist(path)},
             backlog: 16,
             send_timeout: 10_000,
             send_timeout_close: true
           ]),
         :ok <- File.chmod(path, 0o600) do
      {:ok, listener}
    end
  end

  defp prepare_path(path, true) do
    case SocketPath.prepare(path) do
      {:ok, _uid} -> :ok
      error -> error
    end
  end

  defp prepare_path(path, false) do
    File.rm(path)
    :ok
  end

  defp accept(listener, endpoint, allowed_uids, resolver, budget) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        try do
          serve_bounded(socket, endpoint, allowed_uids, resolver, budget)
        catch
          _, _ -> if HTTPAuth.field?(endpoint.field), do: :gen_tcp.send(socket, "unavailable\n")
        after
          :gen_tcp.close(socket)
        end

        accept(listener, endpoint, allowed_uids, resolver, budget)

      {:error, _} ->
        :ok
    end
  end

  # Authentication workers remain separate from ordinary credential providers.
  # A fixed global budget also bounds expensive password work across endpoints.
  defp serve_bounded(socket, endpoint, allowed_uids, resolver, budget) do
    if HTTPAuth.field?(endpoint.field) do
      count = :atomics.add_get(budget, 1, 1)

      try do
        if count <= @http_concurrency,
          do: serve(socket, endpoint, allowed_uids, resolver),
          else: :gen_tcp.send(socket, "unavailable\n")
      after
        :atomics.sub(budget, 1, 1)
      end
    else
      serve(socket, endpoint, allowed_uids, resolver)
    end
  end

  defp serve(socket, endpoint, allowed_uids, resolver) do
    with {:ok, uid} <- Identity.peer_uid(socket),
         true <- uid in allowed_uids || {:error, :peer_not_allowed},
         :ok <- unit_allowed(socket, endpoint),
         {:ok, context} <- UDSServer.runtime_context() do
      resolver.(socket, endpoint.entry_id, endpoint.field, context)
    else
      error ->
        Logger.warning("Credential provider refused #{endpoint.name}: #{reason(error)}")
        if HTTPAuth.field?(endpoint.field), do: :gen_tcp.send(socket, "unavailable\n")
    end
  end

  defp resolve(socket, entry_id, field, context) when field in ["http_basic", "http_proxy"],
    do: HTTPAuth.serve(socket, entry_id, field, context)

  defp resolve(socket, entry_id, field, context),
    do: LocalAPI.deliver_raw(socket, entry_id, field, context)

  # systemd binds its client socket to "\\0<random>/unit/<unit>/<credential>".
  defp unit_allowed(_socket, %{units: []}), do: :ok

  defp unit_allowed(socket, %{units: units}) do
    with {:ok, {:local, address}} <- :inet.peername(socket),
         [_random, "unit", unit, _credential] <- String.split(IO.iodata_to_binary(address), "/"),
         true <- unit in units do
      :ok
    else
      _ -> {:error, :unit}
    end
  end

  defp reason({:error, reason}) when is_atom(reason), do: Atom.to_string(reason)
  defp reason(_), do: "unavailable"
end
