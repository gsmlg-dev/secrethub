defmodule SecretHub.Web.Router do
  use SecretHub.Web, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {SecretHub.Web.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  defp discard_untrusted_forwarded_for(conn, _opts) do
    # Forwarded IP is untrusted until normalized by a trusted-proxy layer.
    Plug.Conn.delete_req_header(conn, "x-forwarded-for")
  end

  # Every route here is reached only through the private management Endpoint.
  pipeline :admin_browser do
    plug :browser
    plug SecretHub.Web.Plugs.LaunchFeatures
  end

  pipeline :admin_api do
    plug :api
    plug :fetch_session
    plug :protect_from_forgery
    plug SecretHub.Web.Plugs.LaunchFeatures
  end

  # Rate-limited authentication pipeline
  pipeline :auth_api do
    plug :api

    plug SecretHub.Web.Plugs.RateLimiter,
      max_requests: 5,
      window_ms: 60_000,
      scope: :auth
  end

  pipeline :cli_access_poll_api do
    plug :api

    plug SecretHub.Web.Plugs.RateLimiter,
      max_requests: 90,
      window_ms: 60_000,
      scope: :cli_access_poll
  end

  pipeline :agent_enrollment_api do
    plug :api

    plug SecretHub.Web.Plugs.RateLimiter,
      max_requests: 30,
      window_ms: 60_000,
      scope: :agent_enrollment
  end

  pipeline :app_certificate_bootstrap_api do
    plug :api
    plug :discard_untrusted_forwarded_for

    plug SecretHub.Web.Plugs.RateLimiter,
      max_requests: 5,
      window_ms: 60_000,
      scope: :app_certificate_bootstrap
  end

  pipeline :app_certificate_renewal_api do
    plug :api
    plug :discard_untrusted_forwarded_for

    plug SecretHub.Web.Plugs.RateLimiter,
      max_requests: 5,
      window_ms: 60_000,
      scope: :app_certificate_renewal
  end

  scope "/", SecretHub.Web do
    pipe_through :browser

    get "/", PageController, :home
  end

  # Root-level health check (no pipeline needed)
  scope "/", SecretHub.Web do
    pipe_through :api

    get "/health", SysController, :health
  end

  # Protected management workflows remain available while the Vault is sealed.
  scope "/vault", SecretHub.Web do
    pipe_through :admin_browser

    live "/init", VaultInitLive, :index
    live "/unseal", VaultUnsealLive, :index
    get "/recover", VaultRecoveryController, :show
    post "/recover", VaultRecoveryController, :recover
  end

  # ManagementIngress protects this sessionless, text-only endpoint.
  scope "/admin", SecretHub.Web do
    get "/metrics", MetricsController, :index
  end

  # Admin routes with authentication
  scope "/admin", SecretHub.Web do
    pipe_through :admin_browser

    get "/", AdminPageController, :index
    get "/operator-devices", OperatorDevicesController, :index
    get "/pki/external", ExternalPKIController, :index
    get "/pki/external/:id", ExternalPKIController, :review
    post "/pki/external", ExternalPKIController, :submit
    post "/operator-devices", OperatorDevicesController, :update
    post "/openvpn/clients/:name/profile", OpenVPNController, :download_profile
    get "/pki/trust-stores/:id/pem", AcmeController, :trust_bundle
    get "/pki/acme/versions/:id/export", AcmeController, :export_pem

    # All admin LiveViews use the admin layout and hook
    live_session :admin,
      on_mount: [{SecretHub.Web.AdminLayoutHook, :default}],
      layout: {SecretHub.Web.Layouts, :admin} do
      live "/dashboard", AdminDashboardLive, :index
      live "/agents", AgentMonitoringLive, :index
      live "/pending-agents", AgentPendingLive, :index
      live "/pending-agents/:id", AgentPendingLive, :show
      live "/cli-access", CliAccessLive, :index
      live "/ssh-access", SSHAccessLive, :index
      live "/openvpn", OpenVPNLive, :index
      live "/agents/:id", AgentMonitoringLive, :show
      live "/secrets", SecretManagementLive, :index
      live "/secrets/:id/versions", SecretVersionHistoryLive, :index
      live "/rotators", SecretRotatorLive, :index
      live "/rotators/:id", SecretRotatorLive, :show
      live "/policies", PolicyManagementLive, :index
      live "/policies/new", PolicyEditorLive, :new
      live "/policies/templates", PolicyTemplatesLive, :index
      live "/policies/:id/edit", PolicyEditorLive, :edit
      live "/policies/:id/simulate", PolicySimulatorLive, :show
      live "/audit", AuditLogLive, :index
      live "/pki", PKIManagementLive, :index
      live "/pki/trust-stores", TrustStoresLive, :index
      live "/pki/acme", AcmeLive, :index
      live "/pki/acme/dns-providers", AcmeLive, :dns_providers
      live "/pki/ca", PKIManagementLive, :cas
      live "/pki/ca/new", PKIManagementLive, :new_ca
      live "/pki/ca/:ca_id", PKIManagementLive, :ca_show
      live "/pki/ca/:ca_id/stats", PKIManagementLive, :ca_stats
      live "/pki/cas", PKIManagementLive, :cas
      live "/pki/cas/new", PKIManagementLive, :new_ca
      live "/pki/cas/:id", PKIManagementLive, :ca_show
      live "/pki/cas/:id/crl", PKIManagementLive, :crl
      live "/pki/crl/:ca_id", PKIManagementLive, :crl
      live "/pki/certificates", PKIManagementLive, :certificates
      live "/pki/certificates/issue", PKIManagementLive, :issue_certificate
      live "/pki/certificates/:serial/revoke", PKIManagementLive, :certificate_revoke
      live "/pki/certificates/:id", PKIManagementLive, :certificate_show
      live "/pki/csr", PKIManagementLive, :csr
      live "/pki/csr/upload", PKIManagementLive, :upload_csr
      live "/pki/search", PKIManagementLive, :search
      live "/pki/analytics", PKIManagementLive, :analytics
      live "/pki/client-auth", ClientAuthLive, :index
      live "/certificates", AdminCertificateLive, :index
      live "/approles", AppRoleManagementLive, :index
      live "/dynamic/postgresql", DynamicPostgreSQLConfigLive, :index
      live "/leases", LeaseViewerLive, :index
      live "/leases/dashboard", LeaseDashboardLive, :index
      live "/templates", TemplateManagementLive, :index
      live "/templates/:template_id", TemplateManagementLive, :show
      live "/cluster", ClusterStatusLive, :index
      live "/cluster/nodes/:node_id", NodeHealthLive, :show
      live "/cluster/alerts", HealthAlertsLive, :index
      live "/cluster/auto-unseal", AutoUnsealConfigLive, :index
      live "/cluster/deployment", DeploymentStatusLive, :index
      live "/engines", EngineConfigurationLive, :index
      live "/engines/new/:type", EngineSetupWizardLive, :new
      live "/engines/:id/health", EngineHealthDashboardLive, :show
      live "/rotations", RotationScheduleLive, :index
      live "/rotations/:id", RotationScheduleLive, :show
      live "/rotations/:id/history", RotationHistoryLive, :show
      live "/alerts", AlertConfigurationLive, :index
      live "/anomalies", AnomalyDetectionLive, :index
      live "/performance", PerformanceDashboardLive, :index
    end
  end

  # Admin API routes
  scope "/admin/api", SecretHub.Web do
    pipe_through :admin_api

    post "/openvpn/authority/import", OpenVPNController, :import_authority, log: false
    post "/openvpn/clients/import", OpenVPNController, :import_client, log: false

    scope "/pki/external" do
      get "/roots", ExternalPKIController, :roots
      post "/roots", ExternalPKIController, :register
      post "/roots/:id/crls", ExternalPKIController, :crl
      post "/intermediate-requests", ExternalPKIController, :create
      get "/intermediate-requests/:id/bundle", ExternalPKIController, :bundle
      post "/intermediate-requests/:id/import", ExternalPKIController, :accept
      post "/intermediate-requests/:id/cancel", ExternalPKIController, :cancel
      get "/intermediate-requests/:id/impact", ExternalPKIController, :impact
      post "/intermediate-requests/:id/activate", ExternalPKIController, :activate
      post "/halt", ExternalPKIController, :halt_issuance
    end

    post "/pki/runtime-server-certificate", RuntimeServerCertificateController, :create
    get "/pki/trust-stores", AcmeController, :trust_stores
    get "/pki/trust-stores/:id", AcmeController, :trust_store
    get "/pki/trust-stores/:id/pem", AcmeController, :trust_bundle
    get "/pki/acme", AcmeController, :index
    post "/pki/acme/providers", AcmeController, :create_provider
    patch "/pki/acme/providers/:id", AcmeController, :update_provider
    post "/pki/acme/accounts", AcmeController, :create_account
    patch "/pki/acme/accounts/:id", AcmeController, :update_account
    post "/pki/acme/accounts/:id/register", AcmeController, :register_account
    post "/pki/acme/certificates", AcmeController, :create_managed
    get "/pki/acme/certificates/:id", AcmeController, :show
    patch "/pki/acme/certificates/:id", AcmeController, :update_managed
    post "/pki/acme/certificates/:id/issue", AcmeController, :issue
    post "/pki/acme/orders/:id/cancel", AcmeController, :cancel
    post "/pki/acme/cleanup/:id/retry", AcmeController, :retry_cleanup
    post "/pki/acme/versions/:id/revoke", AcmeController, :revoke
    get "/pki/acme/versions/:id/export", AcmeController, :export
    get "/dashboard/stats", AdminDashboardController, :system_stats
    get "/dashboard/agents", AdminDashboardController, :connected_agents
    get "/dashboard/secrets", AdminDashboardController, :secret_stats
    get "/dashboard/audit", AdminDashboardController, :audit_logs
    post "/export/audit", AdminDashboardController, :export_audit_logs
    post "/actions/rotate-leases", AdminDashboardController, :rotate_all_leases
    post "/actions/cleanup-expired", AdminDashboardController, :cleanup_expired_secrets
    post "/agents/:id/disconnect", AgentController, :disconnect
    post "/agents/:id/reconnect", AgentController, :reconnect
    post "/agents/:id/restart", AgentController, :restart
    get "/agents/:agent_id/host-credentials", HostCredentialController, :index

    post "/agents/:agent_id/host-credentials/references",
         HostCredentialController,
         :bind

    post "/host-credentials/:id/enable", HostCredentialController, :enable
    post "/host-credentials/:id/disable", HostCredentialController, :disable
    post "/host-credentials/:id/rebind", HostCredentialController, :rebind

    post "/kubernetes/:kind", KubernetesBindingController, :create
    get "/kubernetes/:kind/:id", KubernetesBindingController, :show
    patch "/kubernetes/:kind/:id", KubernetesBindingController, :update
    post "/kubernetes/workloads/:id/policies", KubernetesBindingController, :create_policy
  end

  # Vault mutations and CSRF state belong exclusively to management ingress.
  scope "/v1/sys", SecretHub.Web do
    pipe_through :admin_api

    get "/csrf-token", SysController, :csrf_token
    get "/health/management", SysController, :management_readiness
    post "/init", SysController, :init
    post "/unseal", SysController, :unseal
    post "/seal", SysController, :seal
  end

  scope "/v1/sys", SecretHub.Web do
    pipe_through :api

    get "/seal-status", SysController, :status
    get "/health", SysController, :health
    get "/health/ready", SysController, :readiness
    get "/health/live", SysController, :liveness
  end

  # Authentication API routes (AppRole management - PROTECTED)
  scope "/v1/auth/approle", SecretHub.Web do
    pipe_through :admin_api

    # Role management (requires admin authentication)
    post "/role/:role_name", AuthController, :create_role
    get "/role", AuthController, :list_roles
    get "/role/:role_name", AuthController, :get_role
    post "/role/:role_name/secret-id", AuthController, :rotate_secret_id
    delete "/role/:role_name", AuthController, :delete_role
  end

  # Authentication API routes (AppRole usage - rate limited)
  scope "/v1/auth/approle", SecretHub.Web do
    pipe_through :auth_api

    # AppRole login (public, rate-limited)
    post "/login", AuthController, :login
    post "/renew", AuthController, :renew

    # Public RoleID lookup for AppRole authentication (rate limited)
    get "/role/:role_name/role-id", AuthController, :get_role_id
  end

  # CLI browser-approved login request creation (public, strictly rate limited)
  scope "/v1/auth", SecretHub.Web do
    pipe_through :auth_api

    post "/cli-access", CliAccessController, :create
  end

  # CLI browser-approved login polling (public, rate limited for polling cadence)
  scope "/v1/auth", SecretHub.Web do
    pipe_through :cli_access_poll_api

    get "/cli-access/:request_id", CliAccessController, :poll, log: false
  end

  # Token-authenticated pipeline for Vault-style API
  pipeline :vault_token do
    plug :api
    plug SecretHub.Web.Plugs.VaultTokenAuth
    plug SecretHub.Web.Plugs.LaunchFeatures
  end

  # Secret CRUD API (token-authenticated via X-Vault-Token)
  scope "/v1/secret", SecretHub.Web do
    pipe_through :vault_token

    post "/data/*path", SecretApiController, :create_or_update
    get "/data/*path", SecretApiController, :read
    delete "/data/*path", SecretApiController, :delete
    get "/metadata/*path", SecretApiController, :metadata
  end

  # Agent certificate operations (token-authenticated)
  scope "/v1/agent", SecretHub.Web do
    pipe_through :agent_enrollment_api

    post "/enrollments", AgentEnrollmentController, :create
    get "/enrollments/:id/status", AgentEnrollmentController, :status
    post "/enrollments/:id/csr", AgentEnrollmentController, :submit_csr
    get "/enrollments/:id/connect-info", AgentEnrollmentController, :connect_info
    post "/enrollments/:id/finalize", AgentEnrollmentController, :finalize
  end

  # Agent certificate operations (token-authenticated)
  scope "/v1/agent", SecretHub.Web do
    pipe_through :vault_token

    post "/certificate/renew", AgentCertController, :renew
  end

  # Application certificate bootstrap (public, strictly rate limited)
  scope "/v1/pki/app", SecretHub.Web do
    pipe_through :app_certificate_bootstrap_api

    post "/issue", PKIController, :issue_app_certificate
  end

  # Application certificate renewal (public, current-key proof, rate limited)
  scope "/v1/pki/app", SecretHub.Web do
    pipe_through :app_certificate_renewal_api

    post "/renew", PKIController, :renew_app_certificate
  end

  # PKI trust mutations and application certificate revocation (operator/admin only)
  scope "/v1/pki", SecretHub.Web do
    pipe_through :admin_api

    post "/ca/root/generate", PKIController, :generate_root_ca
    post "/ca/intermediate/generate", PKIController, :generate_intermediate_ca
    post "/sign-request", PKIController, :sign_csr
    post "/app/revoke", PKIController, :revoke_app_certificate
    post "/certificates/:id/revoke", PKIController, :revoke_certificate
  end

  # Dynamic Secrets API routes (token-authenticated)
  scope "/v1/secrets/dynamic", SecretHub.Web do
    pipe_through :vault_token

    # Generate dynamic credentials
    post "/:role", DynamicSecretsController, :generate
  end

  # Lease management API routes (token-authenticated)
  scope "/v1/sys/leases", SecretHub.Web do
    pipe_through :vault_token

    # Lease operations
    post "/renew", DynamicSecretsController, :renew
    post "/revoke", DynamicSecretsController, :revoke
    get "/", DynamicSecretsController, :list
    get "/stats", DynamicSecretsController, :stats
  end

  # PKI read routes (token-authenticated)
  scope "/v1/pki", SecretHub.Web do
    pipe_through :vault_token

    # Certificate operations
    get "/certificates", PKIController, :list_certificates
    get "/certificates/:id", PKIController, :get_certificate
  end

  # Client Auth PKI public bundle and status endpoints
  scope "/v1/pki/client-auth", SecretHub.Web do
    pipe_through :api

    get "/bundle", ClientAuthPKIController, :get_bundle
    get "/authority/status", ClientAuthPKIController, :authority_status
  end

  # Client Auth PKI authenticated management and issuance (operator/admin only)
  scope "/v1/pki/client-auth", SecretHub.Web do
    pipe_through :admin_api

    post "/authority/init", ClientAuthPKIController, :init_authority
    post "/identities", ClientAuthPKIController, :create_identity
    get "/identities", ClientAuthPKIController, :list_identities
    get "/identities/:id", ClientAuthPKIController, :get_identity
    post "/identities/:id/disable", ClientAuthPKIController, :disable_identity
    post "/issue", ClientAuthPKIController, :issue_certificate
    get "/certificates", ClientAuthPKIController, :list_certificates
    get "/certificates/:id", ClientAuthPKIController, :get_certificate
    post "/certificates/:id/revoke", ClientAuthPKIController, :revoke_certificate
    post "/crl/refresh", ClientAuthPKIController, :refresh_crl
    get "/bundle/receipts", ClientAuthPKIController, :list_receipts
  end

  # Application lifecycle mutations (operator/admin only)
  scope "/v1/apps", SecretHub.Web do
    pipe_through :admin_api

    post "/", AppsController, :register_app
    put "/:id", AppsController, :update_app
    delete "/:id", AppsController, :delete_app
    post "/:id/suspend", AppsController, :suspend_app
    post "/:id/activate", AppsController, :activate_app
  end

  # Application management reads (token-authenticated)
  scope "/v1/apps", SecretHub.Web do
    pipe_through :vault_token

    get "/", AppsController, :list_apps
    get "/:id", AppsController, :get_app
    get "/:id/certificates", AppsController, :list_certificates
  end

  # Other API scopes may use custom stacks.
  # scope "/api", SecretHub.Web do
  #   pipe_through :api
  # end

  # Enable LiveDashboard and Swoosh mailbox preview in development
  if Application.compile_env(:secrethub_web, :dev_routes) do
    # If you want to use the LiveDashboard in production, you should put
    # it behind authentication and allow only admins to access it.
    # If your application does not have an admins-only section yet,
    # you can use Plug.BasicAuth to set up some basic authentication
    # as long as you are also using SSL (which you should anyway).
    import Phoenix.LiveDashboard.Router

    scope "/dev" do
      pipe_through :browser

      live_dashboard "/dashboard", metrics: SecretHub.Web.Telemetry
      forward "/mailbox", Plug.Swoosh.MailboxPreview
    end
  end
end
