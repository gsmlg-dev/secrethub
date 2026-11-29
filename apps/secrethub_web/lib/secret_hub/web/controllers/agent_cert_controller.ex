defmodule SecretHub.Web.AgentCertController do
  @moduledoc """
  Controller for agent certificate operations.
  """

  use SecretHub.Web, :controller

  @doc """
  POST /v1/agent/certificate/renew

  Directs HTTP callers to the authenticated Agent runtime renewal protocol.
  """
  def renew(conn, _params) do
    conn
    |> put_status(:not_implemented)
    |> json(%{error: "Use agent:certificate:renew on the authenticated agent:runtime channel"})
  end
end
