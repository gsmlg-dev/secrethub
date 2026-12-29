import Config

# config/runtime.exs is executed for all environments, including
# during releases. It is executed after compilation and before the
# system starts, so it is typically used to load production configuration
# and secrets from environment variables or elsewhere. Do not define
# any compile-time configuration in here, as it won't be applied.
# The block below contains prod specific runtime configuration.

secrethub_role =
  SecretHub.Human.RuntimeRole.resolve!(System.get_env("SECRETHUB_ROLE"), config_env())

human_enabled = SecretHub.Human.RuntimeRole.human_enabled?(secrethub_role)

config :secrethub_human, enabled: human_enabled

config :secrethub_core, :external_pki, %{
  enabled: System.get_env("SECRET_HUB_EXTERNAL_PKI_ENABLED") in ["1", "true"],
  environment_id: System.get_env("SECRET_HUB_EXTERNAL_PKI_ENVIRONMENT"),
  directory: System.get_env("SECRET_HUB_EXTERNAL_PKI_STATE_DIR")
}

# ## Using releases
#
# If you use `mix release`, you need to explicitly enable the server
# by passing the PHX_SERVER=true when you start it:
#
#     PHX_SERVER=true bin/secrethub_core start
#
# Alternatively, you can use `mix phx.gen.release` to generate a `bin/server`
# script that automatically sets the env var above.
if System.get_env("PHX_SERVER") in ~w(true 1) do
  config :secrethub_web, SecretHub.Web.Endpoint, server: true

  if human_enabled do
    config :secrethub_human, SecretHub.HumanWeb.Endpoint, server: true
  end
end

if System.get_env("SECRET_HUB_AGENT_ENDPOINT_SERVER") in ~w(true 1) do
  agent_host = System.get_env("SECRET_HUB_AGENT_ENDPOINT_HOST") || "localhost"
  agent_port = SecretHub.Shared.RuntimeConfig.port!("SECRET_HUB_AGENT_ENDPOINT_PORT", 4665)

  agent_certfile =
    System.get_env("SECRET_HUB_AGENT_ENDPOINT_CERT_PATH") ||
      raise "SECRET_HUB_AGENT_ENDPOINT_CERT_PATH is required when the trusted Agent endpoint is enabled"

  agent_keyfile =
    System.get_env("SECRET_HUB_AGENT_ENDPOINT_KEY_PATH") ||
      raise "SECRET_HUB_AGENT_ENDPOINT_KEY_PATH is required when the trusted Agent endpoint is enabled"

  agent_cacertfile =
    System.get_env("SECRET_HUB_AGENT_ENDPOINT_CA_CERT_PATH") ||
      raise "SECRET_HUB_AGENT_ENDPOINT_CA_CERT_PATH is required when the trusted Agent endpoint is enabled"

  config :secrethub_web, SecretHub.Web.AgentEndpoint,
    server: true,
    http: false,
    pubsub_server: SecretHub.Web.PubSub,
    url: [host: agent_host, port: agent_port],
    https: [
      ip: {0, 0, 0, 0, 0, 0, 0, 0},
      port: agent_port,
      cipher_suite: :strong,
      certfile: agent_certfile,
      keyfile: agent_keyfile,
      thousand_island_options: [
        transport_options: [
          cacertfile: String.to_charlist(agent_cacertfile),
          verify: :verify_peer,
          fail_if_no_peer_cert: false,
          versions: [:"tlsv1.2", :"tlsv1.3"],
          # Dual-stack so IPv4-resolving agents can reach the IPv6 wildcard bind
          ipv6_v6only: false
        ]
      ]
    ]

  config :secrethub_web,
    agent_trusted_endpoint: "wss://#{agent_host}:#{agent_port}/agent/socket/websocket"
end

vpn_name = System.get_env("SECRET_HUB_OPENVPN_SERVER_NAME")

if vpn_name || System.get_env("SECRET_HUB_OPENVPN_PORT") do
  vpn_port = SecretHub.Shared.RuntimeConfig.port!("SECRET_HUB_OPENVPN_PORT", nil)

  unless SecretHub.Core.OpenVPN.PKI.valid_endpoint?(vpn_name, vpn_port) do
    raise ArgumentError, "SECRET_HUB_OPENVPN_SERVER_NAME: invalid_endpoint"
  end

  config :secrethub_core, openvpn_endpoint: %{server_name: vpn_name, port: vpn_port}
end

if config_env() == :prod do
  alias SecretHub.Shared.{RuntimeConfig, RuntimeSecrets}

  human_opt_in = SecretHub.Human.RuntimeConfig.enabled?()

  if (not human_opt_in and (secrethub_role != :core or human_enabled)) or
       (human_opt_in and secrethub_role != :all) do
    raise ArgumentError, "SECRETHUB_ROLE: single_operator_requires_core"
  end

  if System.get_env("SECRET_HUB_ADMIN_ENDPOINT_SERVER") in ~w(true 1) do
    raise ArgumentError, "SECRET_HUB_ADMIN_ENDPOINT_SERVER: unsupported_duplicate_authentication"
  end

  RuntimeConfig.distribution!()
  cluster_node_id = RuntimeSecrets.read!("SECRET_HUB_CLUSTER_NODE_ID")
  database_url = RuntimeConfig.database_url!(RuntimeSecrets.read!("DATABASE_URL"))
  secret_key_base = RuntimeSecrets.read!("SECRET_KEY_BASE")

  if byte_size(secret_key_base) < 64 or String.starts_with?(secret_key_base, "build-only") do
    raise ArgumentError, "SECRET_KEY_BASE: invalid_key"
  end

  audit_key = RuntimeConfig.decode_key!("AUDIT_HMAC_KEY", RuntimeSecrets.read!("AUDIT_HMAC_KEY"))
  audit_key_id = RuntimeSecrets.read!("AUDIT_HMAC_KEY_ID")

  verification_keys =
    RuntimeConfig.verification_keys!(
      RuntimeSecrets.read!("AUDIT_HMAC_VERIFICATION_KEYS", required: false)
    )

  config :secrethub_core,
    cluster_node_id: cluster_node_id,
    launch_profile: if(human_opt_in, do: :human_operator, else: :single_operator),
    enabled_features: [:static_secrets, :client_auth_pki, :public_trust, :acme],
    acme_enabled: System.get_env("SECRET_HUB_ACME_ENABLED", "true") in ~w(true 1),
    audit_hmac_secret: audit_key,
    audit_hmac_key_id: audit_key_id,
    audit_hmac_verification_keys: verification_keys

  config :secrethub_human, enabled: human_opt_in

  human_dynamic_enabled =
    human_opt_in and SecretHub.Human.RuntimeConfig.boolean!("HUMAN_DYNAMIC_ENABLED", false)

  human_mounts =
    if human_dynamic_enabled do
      RuntimeSecrets.read!("HUMAN_DYNAMIC_MOUNTS_FILE")
      |> SecretHub.Core.HumanAccess.MountConfig.load!()
    else
      %{}
    end

  config :secrethub_core,
    human_dynamic_enabled: human_dynamic_enabled,
    human_mounts: human_mounts,
    human_identity_adapter: if(human_opt_in, do: SecretHub.Human.CoreIdentity, else: nil)

  config :secrethub_core, SecretHub.Core.Repo,
    url: database_url,
    pool_size: RuntimeConfig.port!("POOL_SIZE", 10),
    socket_options: if(System.get_env("ECTO_IPV6") in ~w(true 1), do: [:inet6], else: [])

  # The public origin is independent of the private transport address and Host headers.
  origin =
    RuntimeConfig.https_origin!(
      "SECRET_HUB_MANAGEMENT_ORIGIN",
      RuntimeSecrets.read!("SECRET_HUB_MANAGEMENT_ORIGIN")
    )

  additional_origins =
    case RuntimeSecrets.read!("SECRET_HUB_MANAGEMENT_ALLOWED_ORIGINS", required: false) do
      nil ->
        []

      value ->
        value
        |> String.split(",")
        |> Enum.map(fn value ->
          "SECRET_HUB_MANAGEMENT_ALLOWED_ORIGINS"
          |> RuntimeConfig.https_origin!(String.trim(value))
          |> URI.to_string()
        end)
    end

  allowed_origins = Enum.uniq([URI.to_string(origin) | additional_origins])

  port = RuntimeConfig.port!("PORT", 4664)
  management_ip = RuntimeConfig.private_ip!("SECRET_HUB_MANAGEMENT_BIND_IP", "127.0.0.1")
  proxy_ip = RuntimeConfig.private_ip!("SECRET_HUB_TRUSTED_PROXY_IP", "127.0.0.1")
  agent_port = RuntimeConfig.port!("SECRET_HUB_AGENT_ENDPOINT_PORT", 4665)

  if port == agent_port do
    raise ArgumentError, "listeners: conflicting_ports"
  end

  config :secrethub_web, SecretHub.Web.Endpoint,
    url: [scheme: "https", host: origin.host, port: origin.port, path: ""],
    http: [ip: management_ip, port: port],
    https: nil,
    trusted_proxy_ips: [proxy_ip],
    development_direct_access: false,
    secret_key_base: secret_key_base,
    check_origin: allowed_origins

  # Machine HTTP APIs share the Agent TLS listener; this compatibility endpoint never listens.
  config :secrethub_web, SecretHub.Web.MachineEndpoint,
    server: false,
    url: [host: "localhost", port: agent_port],
    http: false,
    secret_key_base: secret_key_base,
    check_origin: false

  if human_opt_in do
    alias SecretHub.Human.RuntimeConfig, as: HumanConfig

    human_database =
      HumanConfig.database!(RuntimeSecrets.read!("HUMAN_DATABASE_URL"), database_url)

    human_key = HumanConfig.key!(RuntimeSecrets.read!("HUMAN_SECRET_KEY_BASE"), secret_key_base)

    human_origin =
      RuntimeConfig.https_url!(
        "HUMAN_ENDPOINT_ORIGIN",
        RuntimeSecrets.read!("HUMAN_ENDPOINT_ORIGIN")
      )

    if human_origin.path not in [nil, "", "/"] or human_origin.host == origin.host,
      do: raise(ArgumentError, "HUMAN_ENDPOINT_ORIGIN: independent_origin_required")

    human_port = RuntimeConfig.port!("HUMAN_ENDPOINT_PORT", 4666)

    if human_port in [port, agent_port],
      do: raise(ArgumentError, "listeners: conflicting_ports")

    if System.get_env("HUMAN_ENCRYPTION_CONFIG") not in [nil, "client-type2-v1"],
      do: raise(ArgumentError, "HUMAN_ENCRYPTION_CONFIG: unsupported_encryption")

    config :secrethub_human,
      signup_enabled: HumanConfig.boolean!("HUMAN_SIGNUPS_ENABLED", false),
      session_ttl: HumanConfig.bounded!("HUMAN_SESSION_TTL", 900, 60..3600),
      reveal_ttl: HumanConfig.bounded!("HUMAN_REVEAL_TTL", 30, 30..60),
      attachment_directory: RuntimeSecrets.read!("HUMAN_ATTACHMENT_DIRECTORY"),
      attachment_max_bytes:
        HumanConfig.bounded!("HUMAN_ATTACHMENT_MAX_BYTES", 10_485_760, 1024..104_857_600),
      attachment_quota_bytes:
        HumanConfig.bounded!("HUMAN_ATTACHMENT_QUOTA_BYTES", 104_857_600, 1024..1_073_741_824)

    config :secrethub_human, SecretHub.Human.Repo,
      url: human_database,
      pool_size: HumanConfig.bounded!("HUMAN_DB_POOL_SIZE", 20, 1..100)

    config :secrethub_human, SecretHub.HumanWeb.Endpoint,
      server: System.get_env("PHX_SERVER") in ~w(true 1),
      url: [scheme: "https", host: human_origin.host, port: human_origin.port],
      http: [
        ip: RuntimeConfig.private_ip!("HUMAN_ENDPOINT_BIND_IP", "127.0.0.1"),
        port: human_port
      ],
      secret_key_base: human_key,
      check_origin: [URI.to_string(%{human_origin | path: nil})]
  end
end

case System.get_env("SECRET_HUB_OPERATOR_ENABLED") do
  value when value in [nil, "false", "0"] ->
    :ok

  value when value in ["true", "1"] ->
    operator_config = SecretHub.Web.OperatorConfig.load!(secrethub_role)
    push = SecretHub.Web.OperatorConfig.push_config(operator_config[:operator])
    profile = Map.put(operator_config[:operator], :push_enabled, not is_nil(push))
    config :secrethub_core, :operator_push, push

    config :secrethub_web,
           SecretHub.Web.OperatorEndpoint,
           Keyword.put(operator_config, :operator, profile)

    config :secrethub_core, operator_node_ref: operator_config[:operator].node_ref

  _ ->
    raise ArgumentError, "SECRET_HUB_OPERATOR_ENABLED: invalid_boolean"
end
