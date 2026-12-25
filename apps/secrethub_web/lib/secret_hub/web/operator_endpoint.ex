defmodule SecretHub.Web.OperatorEndpoint do
  @moduledoc "Isolated operator endpoint. No browser pipeline, method override or socket."

  use Phoenix.Endpoint, otp_app: :secrethub_web

  plug SecretHub.Web.Plugs.NoStore
  plug SecretHub.Web.OperatorRouter
end
