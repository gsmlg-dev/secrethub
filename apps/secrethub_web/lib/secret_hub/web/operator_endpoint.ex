defmodule SecretHub.Web.OperatorEndpoint do
  @moduledoc "Private status-only endpoint. No browser pipeline, method override or socket."

  use Phoenix.Endpoint, otp_app: :secrethub_web

  plug SecretHub.Web.Plugs.NoStore
  plug SecretHub.Web.OperatorRouter
end
