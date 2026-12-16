# Authenticate Caddy clients through SecretHub

Caddy can consume the Agent's signed client CA and CRL bundle for mTLS, or ask a dedicated Agent socket to verify HTTP Basic and proxy credentials. Server certificate delivery is covered in [managed certificates](caddy-certificates.md). The SecretHub management UI continues to require Caddy mTLS. Apply HTTP Basic and proxy authentication to separately authorized services.

## Check the Caddy package first

The installed binary must include the modules required by its configuration. Check with `caddy list-modules` for `tls.client_auth.verifier.secrethub_client_auth`, `http.handlers.secrethub_client_auth` and, for HTTP credentials on Linux, `http.handlers.secrethub_http_auth`.

The [GSMLG Caddy distribution v2.11.9-gsmlg.1](https://github.com/gsmlg-ci/caddy/releases/tag/v2.11.9-gsmlg.1) includes the client PKI modules and Linux HTTP authentication. Its [forward proxy v0.1.0-rc.2](https://github.com/gsmlg-dev/caddy-plugins/tree/v0.1.0-rc.2/forwardproxy) supports native SecretHub delegation. Use SecretHub Agent v1.0.0-rc.42 or a compatible release. Confirm the installed binary and verify the new credentials before switching a live site.

## Prepare the client CA and CRL bundle

Enable the Agent's Client Auth PKI feature with `SECRET_HUB_CLIENT_AUTH_PKI_ENABLED=true` and select its persistent directory with `SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR`. The release enables this feature by default. The NixOS Agent uses `/var/lib/secrethub-agent/client-auth`. Confirm that the Agent has received and validated a signed bundle before configuring Caddy to use it.

Pin the SHA-256 fingerprint of the authorized CA's DER certificate. Compute it from the verified public CA certificate using `openssl x509 -in /path/to/ca.crt -outform DER | sha256sum`. Independently verify the intended CA identity before accepting the fingerprint. A CA transition needs an explicit migration plan for existing clients.

Use the TLS verifier alongside Caddy's required client-certificate verification. Replace the example paths and `<ca-der-sha256>` with the approved lowercase 64-character fingerprint. Keep Caddy's watermark outside the Agent bundle directory, in persistent storage writable by Caddy.

```caddyfile
admin.example.org {
	tls /var/lib/secrethub-caddy/current/admin/fullchain.pem /var/lib/secrethub-caddy/current/admin/key.pem {
		client_auth {
			mode require_and_verify
			trust_pool file /var/lib/secrethub-agent/client-auth/current/ca.crt
			verifier secrethub_client_auth {
				bundle_dir /var/lib/secrethub-agent/client-auth
				watermark_file /var/lib/caddy/secrethub-client-auth/admin.json
				expected_ca_fingerprint <ca-der-sha256>
				poll_interval 5s
			}
		}
	}
	reverse_proxy 127.0.0.1:4664
}
```

The verifier checks the signed bundle, pinned CA, CRL validity and revocation state. It persists generation and CRL-number watermarks to reject rollback. It loads CRL updates without a Caddy restart. Caddy's file trust pool is loaded when the TLS configuration is provisioned, so changing the CA requires a coordinated configuration reload and client migration. Preserve both the Agent and Caddy watermarks across restarts.

In the infrastructure `nix-config` module, `GaoOS.apps.caddy.managedCertificates.clientAuthCAFingerprints."admin.example.org"` selects this mode for an existing virtual-host selector. All selected sites must pin the same CA. The module exposes the signed bundle to Caddy and the delivery commands through a read-only mount at `/run/secrethub-caddy-client-auth`. The mTLS-only service uses `CAP_DAC_READ_SEARCH` to access the bundle. Keep the original Agent state private. The same selector cannot also use `clientAuthTrustKeys`. Enabling the option is an authentication transition that must be verified with an authorized client, a missing certificate, an unrelated CA and a revoked certificate.

## Create HTTP verifier documents

Each document contains `version=1`, a fixed `mode` of `basic` or `proxy`, and a `users` object with 1–64 username-to-verifier entries. The CLI generates a one-user document using PBKDF2-HMAC-SHA256 with 600,000 iterations, a random 16-byte salt and a 32-byte derived key. It reads the password from a bounded pipe. The release launcher rejects a terminal on either stdin or stdout, so pipe the password in and redirect the verifier output to protected storage. Passwords and verifier documents belong outside Nix expressions, command arguments, logs and source control.

For example, run this in Bash with Python 3 and a private `XDG_RUNTIME_DIR`. Python prompts through the terminal without echoing the password, and pipes it directly to the CLI. Only the verifier document is written to the private runtime directory.

```bash
set -o pipefail
umask 077
auth_dir="$(mktemp -d "${XDG_RUNTIME_DIR:?}/secrethub-auth.XXXXXXXX")" || exit 1
python3 -c 'import getpass, sys, warnings; warnings.simplefilter("error", getpass.GetPassWarning); sys.stdout.write(getpass.getpass("Password: "))' \
  | secrethub_agent caddy auth-document --mode basic --username reader \
  > "$auth_dir/basic.json"
```

Generate a separate document with `--mode proxy` for proxy authentication. Usernames must be 1–128 UTF-8 bytes and contain no colon. Passwords must be 1–1024 UTF-8 bytes. Both reject control characters. Passwords may contain colons. To manage multiple users, combine generated verifier entries into one document with the same mode using a protected operator workflow.

Import the generated JSON as a **string field** of an ordinary static Secret through the existing protected secret-management workflow. For example, select the field `http_auth` when creating the binding below. Keep the full document intact inside that field. The verifier remains sensitive because it permits offline password guessing. Remove the temporary verifier file and directory after a verified import, following the host's retention policy.

## Bind each host and authentication mode

Create a reference through the mTLS-protected management API at `POST /admin/api/agents/:agent_id/host-credentials/references`, using the existing management CSRF flow. Supply metadata such as the following, replacing the source ID with the static Secret's stable ID.

```json
{
  "namespace": "generic",
  "service": "caddy.basic.reports",
  "account": "reports",
  "secret_id": "00000000-0000-4000-8000-000000000001",
  "value_field": "http_auth"
}
```

Record the returned binding ID for that Agent. Create a separate reference for proxy mode. Grant the Agent `credential_read` for the required host-credential identity and a separate static-secret `read` permission on the source Secret's path. A reference binding requires both permissions. See [managed references and credential policies](../user-guides/host-keyring.md). The identity's `account` names the reference and is separate from the HTTP usernames inside the document.

Configure fixed provider sockets in the existing NixOS Agent module. These example IDs are identifiers to replace with the two returned binding IDs.

```nix
services.secrethub-agent.credentialProviders = {
  reports-basic = {
    entryId = "00000000-0000-4000-8000-000000000002";
    field = "http_basic";
  };
  forward-proxy = {
    entryId = "00000000-0000-4000-8000-000000000003";
    field = "http_proxy";
  };
};
```

HTTP providers return decisions and cannot be used as `serviceCredentials` or systemd `LoadCredential` values. Leave their `units` lists empty. The NixOS module permits only UID 0 to connect. Caddy therefore needs root access for this configuration. The Agent may retain its unprivileged dynamic UID. Each socket is mode 0600 in the Agent-owned mode-0700 `/run/secrethub-credentials` directory. Caddy verifies the socket path, ownership and server UID through `SO_PEERCRED`, and the Agent independently verifies Caddy's peer UID. Keep these checks and directory permissions intact.

In GaoOS `nix-config`, explicitly enable `GaoOS.apps.caddy.agentHTTPAuth` for direct access to the HTTP provider sockets. The root Caddy unit otherwise lacks permission to connect. This option grants `CAP_DAC_OVERRIDE`, which also bypasses file permissions on other visible paths. Review all providers and the service sandbox before enabling it. Defining a provider alone leaves Caddy's permissions unchanged.

## Place the HTTP handler before the protected service

Use an explicitly ordered `route` so authentication runs before the downstream handler. Preserve the site's existing TLS configuration and use HTTPS for client credentials.

```caddyfile
reports.example.org {
	route {
		secrethub_http_auth {
			mode basic
			socket /run/secrethub-credentials/reports-basic.sock
			realm Reports
			timeout 5s
		}
		reverse_proxy 127.0.0.1:8080
	}
}
```

## Delegate authentication inside the forward proxy

Use the following handler in the existing TLS proxy route. Keep the site's hostname, protocols and destination restrictions. Choose either static `basic_auth` accounts or `secrethub_auth`. Mixing them is rejected. A separate preceding authentication handler would consume the proxy header before the forwarder receives it.

```caddyfile
forward_proxy proxy.example.org {
	secrethub_auth {
		socket /run/secrethub-credentials/forward-proxy.sock
		realm Proxy
		timeout 5s
	}
	protocols h3 h2
	ports 80 443
}
```

The proxy requests a decision before dialing for HTTP or CONNECT. An already established tunnel remains open when a binding is disabled. See the [complete example](https://github.com/gsmlg-ci/caddy/blob/v2.11.9-gsmlg.1/examples/Caddyfile.secrethub) for separate site and proxy routes.

## Check authentication results

| Result | Basic mode | Proxy mode |
| --- | --- | --- |
| Missing, malformed or incorrect credentials | 401 and `WWW-Authenticate` | 407 and `Proxy-Authenticate` |
| Allowed | Continue to the next handler | Continue to the next handler |
| Core, Agent, verifier or audit unavailable | 503 | 503 |

On an allowed request, Basic mode removes `Authorization` and `Proxy-Authorization` before continuing. Proxy mode removes `Proxy-Authorization` and preserves the origin server's `Authorization`. For every valid credential submission, the Agent asks Core to authorize the binding and confirm the source revision. Cached verifier bytes are used only after Core validates the current revisions. Core disconnection never permits an offline authentication fallback.

The local protocol accepts one JSON line per connection, limited to 8192 bytes with a one-second frame deadline. It returns only `allow`, `deny` or `unavailable`, followed by a newline and connection close. Authentication work is bounded to two concurrent requests per provider and four across HTTP providers. The Caddy timeout defaults to five seconds and accepts values from one millisecond to thirty seconds. Apply the deployment's request-rate limits according to its traffic requirements.

## Rotate, disable and verify

Updating the source Secret with a valid document changes the verifier on subsequent Core-authorized requests. Use `POST /admin/api/host-credentials/:id/disable` to disable the reference, `/enable` to restore it, and `/rebind` with `secret_id` and `value_field` to switch its source explicitly. A source update does not re-enable a disabled reference. These operations use the protected management CSRF flow.

The Agent records durable `credential_read` evidence and a separate `authenticate` outcome without password or verifier content. Core records reference lifecycle operations. The Agent reserves audit capacity and appends attempt and release-intent evidence before replying. An audit admission or pre-response append failure prevents an allow response. Before rollout, verify correct and incorrect credentials, mode mismatch, source rotation, disable and re-enable, Agent/Core unavailability and removal of credential headers at the backend. Keep verifier documents and request authentication headers out of diagnostic output.

CRL revocation affects subsequent TLS handshakes after the updated bundle is applied and loaded. HTTP reference changes affect subsequent authentication requests. Existing HTTP streams, WebSockets and CONNECT tunnels continue until closed by their normal connection lifecycle or a separately authorized service action.
