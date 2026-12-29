defmodule SecretHub.Web.AgentController do
  @moduledoc "Management requests for the local Agent runtime."

  use SecretHub.Web, :controller

  alias SecretHub.Core.Agents

  def disconnect(conn, %{"id" => agent_id}) do
    case Agents.request_disconnect(agent_id) do
      {:ok, :requested} ->
        conn |> put_status(:accepted) |> json(%{status: "requested"})

      {:error, :not_found} ->
        conn |> put_status(:not_found) |> json(%{error: "agent_not_found"})

      {:error, :not_connected} ->
        conn |> put_status(:conflict) |> json(%{error: "not_connected"})

      {:error, _reason} ->
        conn |> put_status(:service_unavailable) |> json(%{error: "disconnect_unconfirmed"})
    end
  end

  # Reconnection and process restarts are owned by the host service manager.
  def reconnect(conn, _params), do: unsupported(conn)
  def restart(conn, _params), do: unsupported(conn)

  defp unsupported(conn) do
    conn |> put_status(:not_implemented) |> json(%{error: "unsupported_agent_operation"})
  end
end
