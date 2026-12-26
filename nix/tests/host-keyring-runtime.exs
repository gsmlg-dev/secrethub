# Loaded by the installed Agent release only in the NixOS test VM. Substitute
# the Core connection, keeping the real local socket, provider and audit path.
defmodule SecretHub.KeyringVM.Connection do
  use GenServer

  @impl true
  def init(entries), do: {:ok, %{entries: entries, counts: %{}, probes: 0}}

  @impl true
  def handle_cast({:sync_uds_runtime, _pid}, state), do: {:noreply, state}

  @impl true
  def handle_call(:host_credentials_ready, _from, state) do
    ready = control("runtime") == "ready"
    count = state.probes + 1
    record("readiness", count)
    {:reply, ready, %{state | probes: count}}
  end

  def handle_call({:credential_request, "get", payload, _timeout}, _from, state) do
    %{"audit_request_id" => request, "audit_attempt_id" => attempt} = payload
    true = is_binary(request) and is_binary(attempt)
    resolve(payload, state)
  end

  defp resolve(%{"entry_id" => id}, %{entries: entries} = state) when is_map_key(entries, id) do
    name = Map.fetch!(entries, id)
    command = control(name)

    {count, revision} =
      case state.counts[name] do
        {^command, n, rev} -> {n + 1, rev}
        {_, _, rev} -> {1, rev + 1}
        nil -> {1, 1}
      end

    record(name, count)
    counts = Map.put(state.counts, name, {command, count, revision})

    reply =
      case String.split(command, " ", parts: 3) do
        ["ok" | rest] ->
          credential(id, Enum.join(rest, " "), revision)

        ["limit", limit, value] ->
          if count <= String.to_integer(limit),
            do: credential(id, value, revision),
            else: denied()

        _ ->
          denied()
      end

    {:reply, reply, %{state | counts: counts}}
  end

  defp resolve(
         %{"namespace" => "generic", "service" => "vm", "account" => "bob"},
         %{entries: nil} = state
       ) do
    value =
      File.read!(Path.join(System.fetch_env!("SECRET_HUB_AGENT_STATE_DIR"), "expected-user"))

    {:reply, credential("33333333-2222-4333-8444-555555555555", value, 1), state}
  end

  defp resolve(_, state), do: {:reply, denied(), state}

  defp credential(id, value, revision) do
    {:ok,
     %{
       "entry_id" => id,
       "namespace" => "generic",
       "source_kind" => "owned",
       "resource" => "host-credentials.agent-vm.generic.#{id}",
       "binding_revision" => 1,
       "source_revision" => revision,
       "secret_version" => revision,
       "username" => "bob",
       "value" => String.replace(value, "\\n", "\n"),
       "audit_event_id" => Ecto.UUID.generate()
     }}
  end

  defp denied, do: {:error, %{"reason" => "FORBIDDEN"}}
  defp control(name), do: File.read!("/run/hk-control/" <> name)

  defp record(name, count),
    do: File.write!("/run/secrethub-agent/#{name}.count", to_string(count))

  @impl true
  def format_status(status),
    do: status |> Map.put(:state, :redacted) |> Map.put(:message, :redacted)
end

alias SecretHub.Agent.{Cache, CertVerifier, Connection, Preflight, UDSServer}
alias SecretHub.Agent.AccessAudit.Journal
alias SecretHub.Agent.HostCredentials.Provider

for app <- [:logger, :public_key, :telemetry] do
  {:ok, _} = Application.ensure_all_started(app)
end

:ok = Preflight.run()
state_dir = Application.fetch_env!(:secrethub_agent, :state_dir)
socket_path = Application.fetch_env!(:secrethub_agent, :socket_path)

providers =
  if path = System.get_env("SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS") do
    {:ok, config} = Provider.parse_config(File.read!(path))
    config
  end

entries = if providers, do: Map.new(providers.endpoints, &{&1.entry_id, &1.name})
{:ok, _} = Journal.start_link(state_dir: state_dir)
{:ok, _} = CertVerifier.start_link()
{:ok, _} = Cache.start_link()

{:ok, _} =
  Task.Supervisor.start_link(name: SecretHub.Agent.HostCredentials.Tasks, max_children: 64)

{:ok, _} = GenServer.start_link(SecretHub.KeyringVM.Connection, entries, name: Connection)
{:ok, _} = UDSServer.start_link(socket_path: socket_path, state_dir: state_dir)
:ok = UDSServer.configure_runtime("agent-vm", 2, ["host_credentials_v1"])

if providers do
  {:ok, _} = Provider.start_link(config: providers)
else
  File.write!(Path.join(state_dir, "expected-user"), Base.encode16(:crypto.strong_rand_bytes(24)))
end

Process.sleep(:infinity)
