defmodule SecretHub.Web.AgentEndpoint do
  @moduledoc """
  Agent HTTPS enrollment and certificate-authenticated WebSocket runtime endpoint.
  """

  use Phoenix.Endpoint, otp_app: :secrethub_web

  alias SecretHub.Web.AgentRuntimeSerializer

  socket "/agent/socket", SecretHub.Web.AgentTrustedSocket,
    websocket: [
      connect_info: [:peer_data],
      serializer: [
        {AgentRuntimeSerializer.V1, "~> 1.0.0"},
        {AgentRuntimeSerializer.V2, "~> 2.0.0"}
      ],
      max_frame_size: AgentRuntimeSerializer.max_frame_size()
    ],
    longpoll: false

  plug SecretHub.Web.Plugs.NoStore
  plug Plug.RequestId
  plug Plug.Telemetry, event_prefix: [:phoenix, :agent_endpoint]

  plug Plug.Parsers,
    parsers: [:urlencoded, :multipart, :json],
    pass: ["*/*"],
    json_decoder: Phoenix.json_library()

  plug Plug.Head
  plug SecretHub.Web.MachineRouter
end
