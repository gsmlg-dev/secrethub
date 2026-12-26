defmodule SecretHub.Agent.Application do
  @moduledoc false

  use Application
  alias SecretHub.Agent.HostCredentials.Provider
  alias SecretHub.Agent.Kubernetes.Runtime, as: KubernetesRuntime
  alias SecretHub.Shared.LaunchProfile

  @impl true
  def start(_type, _args) do
    # Check if agent is enabled (default: true)
    # Set `config :secrethub_agent, enabled: false` in dev.exs to disable
    if Application.get_env(:secrethub_agent, :enabled, true) do
      with :ok <- SecretHub.Agent.Preflight.startup_validate() do
        start_agent()
      end
    else
      # Return empty supervisor when disabled
      Supervisor.start_link([], strategy: :one_for_one, name: SecretHub.Agent.Supervisor)
    end
  end

  defp start_agent do
    core_url = configured_value(:core_url, "SECRET_HUB_AGENT_CORE_URL")
    core_endpoints = [core_url]

    client_auth_pki_enabled =
      case System.get_env("SECRET_HUB_CLIENT_AUTH_PKI_ENABLED") do
        val when val in ["true", "1", "yes"] -> true
        val when val in ["false", "0", "no"] -> false
        _ -> Application.get_env(:secrethub_agent, :client_auth_pki_enabled, false)
      end

    bundle_dir =
      System.get_env("SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR") ||
        Application.get_env(
          :secrethub_agent,
          :client_auth_bundle_dir,
          "/var/lib/secrethub/pki/client-auth"
        )

    state_dir =
      System.get_env(
        "SECRET_HUB_AGENT_STATE_DIR",
        Application.get_env(:secrethub_agent, :state_dir)
      ) ||
        Path.expand("~/.local/state/secrethub/agent")

    pki_children =
      if client_auth_pki_enabled do
        pki_opts = [
          bundle_dir: bundle_dir,
          state_dir: state_dir
        ]

        pki_opts =
          case SecretHub.Agent.IdentityStore.load(state_dir) do
            {:ok, %SecretHub.Agent.IdentityStore{agent_id: id}}
            when is_binary(id) and id != "" ->
              Keyword.put(pki_opts, :agent_id, id)

            _ ->
              pki_opts
          end

        [
          {SecretHub.Agent.PKI.TrustBundleManager, pki_opts}
        ]
      else
        []
      end

    children =
      [
        # Durable evidence must outlive all consumers under :rest_for_one.
        {SecretHub.Agent.AccessAudit.Journal,
         [state_dir: state_dir] ++
           Application.get_env(:secrethub_agent, :access_audit_journal, [])},
        SecretHub.Agent.AccessAudit.Reporter,
        SecretHub.Agent.CertVerifier,

        # Cache for secrets
        SecretHub.Agent.Cache,

        # Bounded credential requests and Core pushes. Permanent provider
        # acceptors have their own lifetime-bound supervisor and use no slots.
        {Task.Supervisor, name: SecretHub.Agent.HostCredentials.Tasks, max_children: 64},

        # Endpoint manager for multi-endpoint failover
        {SecretHub.Agent.EndpointManager,
         [
           core_endpoints: core_endpoints,
           state_dir: state_dir,
           health_check_interval:
             Application.get_env(:secrethub_agent, :endpoint_health_check_interval, 30_000),
           failover_threshold:
             Application.get_env(:secrethub_agent, :endpoint_failover_threshold, 3)
         ]},

        # Bootstrap trusted runtime connection from local identity or enrollment
        {SecretHub.Agent.RuntimeBootstrapper,
         [
           core_url: core_url,
           core_endpoints: core_endpoints,
           state_dir: state_dir,
           enrollment_opts: Application.get_env(:secrethub_agent, :enrollment_opts, [])
         ]}
      ] ++
        pki_children ++
        ssh_children() ++
        [
          # Lease renewer for dynamic secrets
          {SecretHub.Agent.LeaseRenewer,
           [
             core_url: core_url,
             callbacks: %{
               on_renewed: &handle_renewed/1,
               on_failed: &handle_failed/1,
               on_expiring_soon: &handle_expiring_soon/1,
               on_expired: &handle_expired/1
             }
           ]},

          # Unix Domain Socket server for application connections
          {SecretHub.Agent.UDSServer,
           [
             socket_path:
               Application.get_env(
                 :secrethub_agent,
                 :socket_path,
                 "/var/run/secrethub/agent.sock"
               ),
             state_dir: state_dir,
             max_connections: Application.get_env(:secrethub_agent, :max_connections, 100)
           ]}
        ] ++ credential_provider_children() ++ KubernetesRuntime.children()

    children =
      Enum.reject(children, fn
        {SecretHub.Agent.LeaseRenewer, _opts} ->
          not LaunchProfile.enabled?(:dynamic_secrets, :secrethub_agent)

        _ ->
          false
      end)

    # :rest_for_one ensures downstream children restart when an upstream
    # dependency crashes (e.g., if RuntimeBootstrapper dies, LeaseRenewer
    # and UDSServer restart since they depend on the Core connection).
    opts = [strategy: :rest_for_one, name: SecretHub.Agent.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # systemd LoadCredential= providers are opt-in; invalid configuration stops
  # startup instead of silently disabling a service's credential source.
  defp credential_provider_children do
    case System.get_env("SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS") ||
           Application.get_env(:secrethub_agent, :credential_providers) do
      path when is_binary(path) and path != "" ->
        config =
          with {:ok, json} <- File.read(path),
               {:ok, config} <- Provider.parse_config(json) do
            config
          else
            {:error, reason} ->
              raise "SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS is invalid: #{inspect(reason)}"
          end

        [{Provider, config: config}]

      _ ->
        []
    end
  end

  defp ssh_children do
    settings = Application.get_all_env(:secrethub_agent)

    if settings[:ssh_lookup_enabled] || settings[:ssh_signing_enabled] do
      [{SecretHub.Agent.SSH.Supervisor, settings}]
    else
      []
    end
  end

  defp configured_value(key, env_name) do
    value = System.get_env(env_name) || Application.get_env(:secrethub_agent, key)

    if is_binary(value) and value != "" do
      value
    else
      raise """
      #{env_name} is required to start the SecretHub Agent.
      For example: https://secrethub.example.com
      """
    end
  end

  # Lease renewal callbacks

  defp handle_renewed(lease) do
    # Update cache with renewed lease information
    require Logger

    Logger.info("Lease renewed successfully",
      lease_id: lease.id,
      secret_path: lease.secret_path,
      new_expiry: lease.expires_at
    )

    # TODO: Update cache expiry time for this secret
  end

  defp handle_failed(lease) do
    # Lease renewal failed permanently
    require Logger

    Logger.error("Lease renewal failed permanently",
      lease_id: lease.id,
      secret_path: lease.secret_path,
      retries: lease.retry_count
    )

    # TODO: Remove from cache and notify application
    # TODO: Maybe trigger alarm or send metric
  end

  defp handle_expiring_soon(lease) do
    # Lease is expiring soon (< 5 minutes)
    require Logger

    Logger.warning("Lease expiring soon",
      lease_id: lease.id,
      secret_path: lease.secret_path,
      expires_at: lease.expires_at
    )

    # TODO: Trigger warning metric
  end

  defp handle_expired(lease) do
    # Lease has expired
    require Logger

    Logger.error("Lease expired",
      lease_id: lease.id,
      secret_path: lease.secret_path
    )

    # TODO: Remove from cache
    # TODO: Trigger alarm
  end
end
