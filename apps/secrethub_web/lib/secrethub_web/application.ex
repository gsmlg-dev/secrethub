defmodule SecretHub.Web.Application do
  # See https://hexdocs.pm/elixir/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application
  require Logger

  alias SecretHub.Core.Shutdown
  alias SecretHub.Web.AgentEndpoint
  alias SecretHub.Web.AgentEndpointManager
  alias SecretHub.Web.Endpoint
  alias SecretHub.Web.OperatorEndpoint

  @impl true
  def start(_type, _args) do
    # Trap exits to enable graceful shutdown
    Process.flag(:trap_exit, true)

    children =
      [
        SecretHub.Web.Telemetry,
        {DNSCluster, query: Application.get_env(:secrethub_web, :dns_cluster_query) || :ignore},
        {Phoenix.PubSub, name: SecretHub.Web.PubSub},
        # Start a worker by calling: SecretHub.Web.Worker.start_link(arg)
        # {SecretHub.Web.Worker, arg},
        {SecretHub.Web.Plugs.RateLimiter, :server},
        # Start to serve requests, typically the last entry
        SecretHub.Web.Endpoint
      ] ++ agent_endpoint_children() ++ operator_endpoint_children()

    # See https://hexdocs.pm/elixir/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: SecretHub.Web.Supervisor]
    result = Supervisor.start_link(children, opts)

    with {:ok, _pid} <- result do
      maybe_start_dev_agent_endpoint()
    end

    Logger.info("SecretHub.Web.Application started")
    result
  end

  defp operator_endpoint_children do
    if Application.get_env(:secrethub_web, OperatorEndpoint, [])[:server] == true do
      [OperatorEndpoint]
    else
      []
    end
  end

  defp agent_endpoint_children do
    if Application.get_env(:secrethub_web, SecretHub.Web.AgentEndpoint, [])[:server] do
      [SecretHub.Web.AgentEndpoint]
    else
      []
    end
  end

  # Enrollment and runtime share this listener, so it must start before any
  # enrollment request. A fresh dev install needs Vault/CA setup followed by
  # a Core restart before development TLS material can be generated.
  defp maybe_start_dev_agent_endpoint do
    if Application.get_env(:secrethub_web, :dev_mode, false) do
      case AgentEndpointManager.ensure_started() do
        :ok ->
          :ok

        {:error, reason} ->
          Logger.warning(
            "Trusted Agent endpoint not started at boot: #{inspect(reason)}. " <>
              "Initialize and unseal the Vault, configure the CA, then restart Core."
          )
      end
    else
      :ok
    end
  end

  @impl true
  def stop(_state) do
    Logger.info("SecretHub.Web.Application stopping...")

    # Trigger graceful shutdown with connection draining
    # This is the primary shutdown handler for HTTP connections
    Shutdown.graceful_shutdown(
      timeout_ms: 25_000,
      drain_connections: true,
      wait_for_jobs: false
    )

    Logger.info("SecretHub.Web.Application stopped")
    :ok
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    Endpoint.config_change(changed, removed)

    if Process.whereis(AgentEndpoint) do
      AgentEndpoint.config_change(changed, removed)
    end

    if Process.whereis(OperatorEndpoint) do
      OperatorEndpoint.config_change(changed, removed)
    end

    :ok
  end
end
