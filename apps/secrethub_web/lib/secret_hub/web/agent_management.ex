defmodule SecretHub.Web.AgentManagement do
  @moduledoc """
  Management projections. Connection state belongs to the local runtime registry.
  Registration and certificate state persist independently of that registry.
  """

  alias SecretHub.Core.Agents
  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Core.Audit

  def connections do
    Map.new(ConnectionManager.list_connections(), &{&1.agent_id, &1})
  catch
    :exit, _ -> nil
  end

  def online(nil), do: nil

  def online(connections) do
    Agents.list_agents()
    |> Enum.filter(&Map.has_key?(connections, &1.agent_id))
    |> Enum.map(&display(&1, connections))
    |> Enum.sort_by(& &1.last_seen, {:desc, DateTime})
  end

  def display(agent, connections) do
    connection = connections && Map.get(connections, agent.agent_id)
    metadata = agent.metadata || %{}

    %{
      id: agent.agent_id,
      name: agent.name || agent.agent_id,
      registration: agent.status,
      status: status(agent.status, connections, connection),
      connected: not is_nil(connection),
      last_seen: last_seen(agent, connection),
      os: metadata["os"] || "Unknown",
      ip_address: agent.ip_address || "Unknown",
      version: metadata["version"] || "Unknown",
      certificate_fingerprint: fingerprint(agent.certificate),
      connection_time: connection && connection.connected_at,
      uptime_hours:
        connection && DateTime.diff(DateTime.utc_now(), connection.connected_at) / 3600
    }
  end

  def activity(agent_id) do
    Audit.search_logs(%{agent_id: agent_id, limit: 5})
    |> Enum.map(&Map.take(&1, [:event_type, :timestamp, :sequence_number]))
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> nil
  end

  def disconnect(agent_id) do
    case Agents.request_disconnect(agent_id) do
      {:ok, :requested} ->
        {:info, "Disconnect requested. The Agent may reconnect automatically."}

      {:error, :not_connected} ->
        {:error, "No live connection on this Core."}

      {:error, :not_found} ->
        {:error, "Agent not found."}

      {:error, _reason} ->
        {:error, "Disconnect could not be confirmed. Check the connection and audit log."}
    end
  end

  defp last_seen(agent, nil), do: agent.last_seen_at || agent.last_heartbeat_at
  defp last_seen(_agent, connection), do: connection.last_seen_at

  defp fingerprint(nil), do: nil
  defp fingerprint(cert), do: cert.canonical_fingerprint || cert.fingerprint

  defp status(state, _, _) when state in [:revoked, :suspended], do: state
  defp status(_, nil, _), do: :unknown
  defp status(_, _, nil), do: :disconnected
  defp status(_, _, _), do: :connected
end
