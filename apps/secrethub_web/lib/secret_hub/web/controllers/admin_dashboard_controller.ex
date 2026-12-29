defmodule SecretHub.Web.AdminDashboardController do
  @moduledoc """
  Dashboard controller for admin interface.

  Provides JSON APIs for dashboard data and admin management actions.
  """

  use SecretHub.Web, :controller

  alias SecretHub.Core.{Audit, Secrets}
  alias SecretHub.Core.Auth.AppRole
  alias SecretHub.Web.AgentManagement

  def system_stats(conn, _params) do
    secret_stats = Secrets.get_secret_stats()
    connections = AgentManagement.connections()
    roles = AppRole.list_roles()

    stats = %{
      total_secrets: secret_stats.total,
      active_agents: connections && map_size(connections),
      total_roles: length(roles),
      static_secrets: secret_stats.static,
      dynamic_secrets: secret_stats.dynamic
    }

    conn
    |> put_resp_content_type("application/json")
    |> json(%{status: "ok", data: stats})
  end

  def connected_agents(conn, _params) do
    case AgentManagement.online(AgentManagement.connections()) do
      nil ->
        conn |> put_status(:service_unavailable) |> json(%{error: "registry_unavailable"})

      agents ->
        data =
          Enum.map(agents, &Map.take(&1, [:id, :name, :status, :last_seen, :os, :ip_address]))

        json(conn, %{status: "ok", data: data})
    end
  end

  def secret_stats(conn, _params) do
    stats = Secrets.get_secret_stats()

    conn
    |> put_resp_content_type("application/json")
    |> json(%{status: "ok", data: stats})
  end

  def audit_logs(conn, params) do
    with {:ok, filters} <- audit_filters(params) do
      logs =
        filters
        |> Map.put(:limit, 50)
        |> Audit.search_logs()
        |> Enum.map(
          &Map.take(&1, [
            :id,
            :timestamp,
            :event_type,
            :actor_id,
            :agent_id,
            :access_granted,
            :correlation_id
          ])
        )

      json(conn, %{status: "ok", data: logs})
    else
      :error -> invalid_filter(conn)
    end
  end

  def export_audit_logs(conn, params) do
    with {:ok, filters} <- audit_filters(params) do
      conn
      |> put_resp_content_type("text/csv")
      |> put_resp_header("content-disposition", "attachment; filename=\"audit-logs.csv\"")
      |> send_resp(200, Audit.export_to_csv(filters))
    else
      :error -> invalid_filter(conn)
    end
  end

  defp audit_filters(params) do
    with {:ok, type} <- optional_value(params["event_type"]),
         {:ok, agent} <- optional_value(params["agent_id"]),
         {:ok, from} <- timestamp(params["from"]),
         {:ok, to} <- timestamp(params["to"]),
         true <- is_nil(from) or is_nil(to) or DateTime.compare(from, to) != :gt do
      event = if type != "all", do: type
      filters = %{agent_id: agent, event_type: event, from: from, to: to}
      {:ok, Map.reject(filters, fn {_, value} -> is_nil(value) end)}
    else
      _ -> :error
    end
  end

  defp optional_value(nil), do: {:ok, nil}
  defp optional_value(value) when is_binary(value) and value != "", do: {:ok, value}
  defp optional_value(_), do: :error

  defp timestamp(nil), do: {:ok, nil}

  defp timestamp(value) when is_binary(value) do
    case DateTime.from_iso8601(value) do
      {:ok, time, _} -> {:ok, time}
      _ -> :error
    end
  end

  defp timestamp(_), do: :error

  defp invalid_filter(conn) do
    conn |> put_status(:bad_request) |> json(%{error: "invalid_audit_filter"})
  end

  def rotate_all_leases(conn, _params), do: unsupported(conn)
  def cleanup_expired_secrets(conn, _params), do: unsupported(conn)

  defp unsupported(conn) do
    conn |> put_status(:not_implemented) |> json(%{error: "unsupported_maintenance_operation"})
  end
end
