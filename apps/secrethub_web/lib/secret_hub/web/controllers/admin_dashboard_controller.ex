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
    filters =
      case Map.get(params, "event_type", "all") do
        "all" -> %{limit: 50}
        type -> %{event_type: type, limit: 50}
      end

    logs = Audit.search_logs(filters)

    log_data =
      Enum.map(logs, fn log ->
        Map.take(log, [
          :id,
          :timestamp,
          :event_type,
          :actor_id,
          :agent_id,
          :access_granted,
          :correlation_id
        ])
      end)

    conn
    |> put_resp_content_type("application/json")
    |> json(%{status: "ok", data: log_data})
  end

  def export_audit_logs(conn, params) do
    filters = Map.take(params, ["event_type", "from", "to"])

    csv_data = Audit.export_to_csv(filters)

    conn
    |> put_resp_content_type("text/csv")
    |> put_resp_header("content-disposition", "attachment; filename=\"audit-logs.csv\"")
    |> send_resp(200, csv_data)
  end

  def rotate_all_leases(conn, _params), do: unsupported(conn)
  def cleanup_expired_secrets(conn, _params), do: unsupported(conn)

  defp unsupported(conn) do
    conn |> put_status(:not_implemented) |> json(%{error: "unsupported_maintenance_operation"})
  end
end
