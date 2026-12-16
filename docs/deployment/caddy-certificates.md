# Deliver managed certificates to Caddy

Use the ACME page in the mTLS-protected SecretHub management UI to configure the account, DNS provider and certificate names. Wait for a published certificate version. For each Caddy host, bind an Agent host credential reference to that certificate's output secret and select the `combined_pem` field. Use the binding ID for that host.

For client CA/CRL delivery and Agent-backed HTTP credentials, see [Caddy authentication](caddy-authentication.md).

The Linux Agent release provides these commands for a local service:

```sh
secrethub_agent caddy prepare --config /etc/secrethub/caddy.json
secrethub_agent caddy sync --config /etc/secrethub/caddy.json
```

The service needs the same access as Caddy to its configuration and certificate files, access to the system Agent's private Unix socket, and trusted paths for `flock`, `sh` and GNU `timeout`. The JSON contains references, fixed command arguments and probe endpoints. Keep it writable only by the operator. Keep private keys out of the configuration.

```json
{
  "socket_path": "/run/secrethub-agent/agent.sock",
  "directory": "/var/lib/secrethub-caddy",
  "validate_command": ["/usr/bin/caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
  "reload_command": ["/usr/bin/caddy", "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--force"],
  "certificates": [{
    "name": "app",
    "entry_id": "00000000-0000-4000-8000-000000000001",
    "server_name": "app.example.org",
    "connect_host": "127.0.0.1",
    "port": 443
  }]
}
```

Replace the example ID, names and paths. For a private server CA, set `ca_file`. For a client-authenticated listener, set both `client_certificate_file` and `client_key_file` to local probe credentials. List every other serving endpoint under the same certificate in `additional_probes`, with its own `server_name`, `connect_host` and `port`. Each probe uses SNI, validates the server chain and compares the leaf fingerprint. It sends `HEAD /` and requires an HTTP response to verify application-layer adoption. A protected endpoint can instead set `expect_client_certificate_required` to `true` and omit the client credentials. That probe requires the verified leaf and the specific TLS 1.3 client-certificate-required alert. Verify an authorized client separately when changing its trust pool.

Run `prepare` before switching the Caddyfile to `<directory>/current/<name>/fullchain.pem` and `key.pem`. It checks the whole batch and Caddy configuration. During a temporary Agent outage it can reuse a valid prepared batch. An explicit permission denial fails preparation. Keep the existing Caddy client-auth trust pool and its storage available.

After every HTTPS hostname has a published certificate and a binding, configure Caddy with `auto_https disable_certs`, preserve HTTPS redirection and client authentication, and remove site issuers. A site with client authentication uses one `tls <fullchain> <key> { ... }` directive containing its existing client-auth options. Start Caddy, run `sync` and schedule it for renewal. A successful sync confirms the running listener served the selected leaf. If validation, reload or a probe fails, inspect the service exit status and rollback result. Verify the listener directly when rollback reports failure.

When the authorized batch matches the files on disk, `sync` validates the configuration and probes every listener before attempting a reload. Healthy listeners keep their existing connections. If the running certificates are stale, the Agent reloads and verifies them again. A changed batch always triggers a reload.

The files have mode 0600 and their directories have mode 0700. Restrict backups and destruction of previous generation directories to the host's key-retention policy.
