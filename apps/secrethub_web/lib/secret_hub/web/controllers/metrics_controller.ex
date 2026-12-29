defmodule SecretHub.Web.MetricsController do
  @moduledoc "Private management scrape target for Prometheus text format 0.0.4."

  use SecretHub.Web, :controller

  alias SecretHub.Web.{Endpoint, Prometheus}

  def index(conn, _params) do
    # Never inherit the development LAN exception for this operational endpoint.
    if Endpoint.config(:development_direct_access, false) do
      send_resp(conn, 404, "")
    else
      conn
      |> put_resp_content_type("text/plain; version=0.0.4")
      |> put_resp_header("x-content-type-options", "nosniff")
      |> send_resp(200, Prometheus.render())
    end
  end
end
