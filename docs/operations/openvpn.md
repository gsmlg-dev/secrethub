# OpenVPN with a dedicated SecretHub authority

The fleet starts with a new CA, an empty revocation list and zero clients.
Keep the existing UDP listeners, DNS, address pools and routing in nix-config.
Every client needs a newly issued profile, including the home router. The
existing EasyRSA material, client list and address leases stay out of SecretHub.

## Initialize the authority

The NixOS module on the Core host passes the OpenVPN server's `serverName` and
`port` to Core as `SECRET_HUB_OPENVPN_SERVER_NAME` and `SECRET_HUB_OPENVPN_PORT`.
The fleet endpoint is `vpn-servers.gsmlg.net` on UDP 1294. Declare both values
before enabling managed delivery on any gateway. A partial or invalid declaration
stops Core startup. A declared endpoint disables both import APIs.

1. Unseal the Vault and open `/admin/openvpn` through Caddy with a management
   client certificate. Check the read-only endpoint and select **Initialize
   authority** to create it immediately. The hourly reconciliation job at minute
   19 also initializes a missing declared authority after unseal.
2. Check the displayed CA SHA-256 fingerprint, CRL next update and empty client
   list. Repeated initialization cannot replace the issuer. If the declared
   endpoint differs from the stored one, reconciliation reports
   `endpoint_mismatch`. Restore the correct declaration before retrying.
3. Issue each client under a distinct name and download its inline `.ovpn`
   profile. The name also determines any client-specific routes on the gateway.
   Use `home-router` for the router. Protect profiles like private keys. Supply a
   passphrase when the client supports it and keep it separate from the file.

Core signs P-256 server and client certificates with distinct TLS purposes. The
ten-year CA is independent of Agent enrollment and management mTLS. Its signing
key stays encrypted in Core. The `openvpn` PKI event stream records initialization,
issuance, revocation, renewal and CRL publication in the same database transaction
as the corresponding state change. Audit events also cover profile downloads.

## Switch and verify the gateways

1. Bind each gateway Agent to the `bundle` field of `pki.openvpn.server`. It
   contains the public CA, server certificate and key, TLS wrapping key and
   signed CRL. Create a separate `generic` reference for each gateway, with
   service `openvpn`, account `gateway` and value field `bundle`. Grant the
   gateway Agent `credential_read` on
   `host-credentials.<agent-uuid>.generic.<binding-uuid>` and `read` on
   `pki.openvpn.server`. Set that gateway's `managedBundle.bindingId` to the
   binding UUID. Check the delivered CA fingerprint against the management page.
2. Keep an independent recovery path. Start with a gateway that is not serving
   the home router. Use the staged rollout in nix-config's `docs/openvpn.md`.
   During mixed operation, pin the test profile's `remote` to that gateway and
   retain the original `verify-x509-name`. Verify TLS, DNS and routed traffic.
3. Connect two fresh test clients. Disable one, check the CRL on the gateway,
   and verify that the disabled session closes and cannot reconnect. The other
   client must continue carrying traffic. Re-enable the first client, supply a
   new passphrase if required and export its replacement profile. Verify its
   new serial connects and the old serial remains revoked.
4. Move the home router to a verified gateway with its new profile before
   converting its previous gateway. Check each remaining gateway individually,
   including rejection of old profiles, before resuming DNS-based selection.

Server certificates last up to 365 days and renew with a new key within 30 days
of expiry. The signed CRL lasts up to 30 days and refreshes within seven days
of expiry. Check the next update on every gateway after renewal. Client
certificates last up to 365 days. Export a replacement after re-enabling an
expired or disabled client. Plan a separate CA rollover before issuer expiry.

---

## Optional compatibility import for standalone installations

Only standalone installations without either endpoint variable can import
existing trust. Skip this section for the Nix-managed fleet.

Run `scripts/openvpn/import_easyrsa.py` locally with Python 3 and OpenSSL 3. Supply
an operator-prepared, protected local copy of the authoritative EasyRSA `pki/`
directory and the matching `tls-crypt.key`. Run it where the protected local PKI is available.

The local copy needs `ca.crt`, `crl.pem`, `index.txt`, `issued/<CN>.crt`, and, for a
complete import, `private/ca.key`, the server key, and active client keys. Keep the
copy protected with owner-only access. Do not place private material or generated
profiles in this repository, terminal logs, issue bodies or shell arguments.

Set the server CN and UDP port to match the imported server certificate and
listener. Existing profiles retain their CA, server identity, client serials and
tls-crypt key.

### Read-only metadata preflight

```sh
python3 scripts/openvpn/import_easyrsa.py preflight \
  --pki /protected/easyrsa/pki \
  --server-name vpn.example.test \
  --port 1294
```

Preflight reads public PKI metadata locally. It reports client names, serials, expirations,
key-file presence, the CA fingerprint, CRL expiry and selection counts.

Review those names and counts against the authoritative local inventory. The
selection includes unexpired `V` clients and excludes the declared server,
expired certificates, and historical revoked rows. It verifies each selected
certificate's issuer, purpose, serial, CN and index expiry. Duplicate serials,
duplicate active client names, inconsistent index data, future-valid certificates
and active certificates already present in the CRL stop the import. Retired key files are optional for expired rows.

The CRL must be a current, complete, CA-signed CRL covering every `R` serial in
`index.txt`. Additional revoked serials already present in that CRL are also
retained. If the CRL is stale or omits a revocation, regenerate it using the
operator's existing EasyRSA procedure, then run preflight again.

### Import authority and clients atomically

Use the final HTTPS management origin and an existing management client
certificate/key. `--management-ca` selects a local HTTPS trust anchor when
the issuer is outside the system trust store. Hostname verification applies to all requests.

```sh
python3 scripts/openvpn/import_easyrsa.py import \
  --pki /protected/easyrsa/pki \
  --tls-crypt /protected/easyrsa/tls-crypt.key \
  --server-name vpn.example.test \
  --port 1294 \
  --management-url https://admin.example.test \
  --management-client-cert /protected/management/client.pem \
  --management-client-key /protected/management/client-key.pem
```

The utility obtains the session cookie and CSRF token from `/v1/sys/csrf-token` over mTLS, then sends one `POST /admin/api/openvpn/authority/import` containing the
existing authority/server material, tls-crypt key, signed CRL, selected clients,
and the complete revoked serial inventory. Core validates and imports them in
one transaction. A client or revocation validation failure leaves the authority
unconfigured. The response must be HTTP 201 with `data.imported = true`.

Keys and payloads stay in process memory and verified HTTPS. The utility never
prints or saves a request body, private key, passphrase or profile; it also refuses
redirects, URL credentials and HTTP origins, and does not use environment HTTP
proxies. Errors show only sanitized local diagnostics or an HTTP status.

By default every selected client must have a matching private key. Choose one of
these explicit modes when some client keys are encrypted or unavailable.

- Add `--prompt-key-passwords` to enter encrypted CA, client or management key
  passphrases interactively. Passwords reach OpenSSL through private pipes and
  the import endpoint through mTLS. Encrypted client PEM is preserved exactly.
  The utility never writes a decrypted client key or downgrades its encryption.
- Add `--certificate-only` to omit **all** client private keys. Those clients can
  be tracked and revoked, but their profiles cannot be exported until matching
  keys are imported separately or replacement credentials are issued. CA and
  server signing/delivery keys are still required.

Encrypted server private keys are currently unsupported by the authority import
contract. The utility fails explicitly rather than converting them silently.
Password prompts require a private interactive terminal and refuse an echoing
stdin fallback. There are no command-line or environment password options.

If a request times out after transmission, its transaction outcome is uncertain.
Inspect `/admin/openvpn` through the same protected management origin before
retrying. An already configured authority returns HTTP 409.

## Acceptance after import

Through `/admin/openvpn`, compare the imported client names, serials, enabled
state and expirations with preflight. Certificate-only imports should be
non-exportable. Confirm that the shared CA and all prior CRL revocations are
retained before enabling gateway delivery.

Bind each gateway Agent to field `bundle` on `pki.openvpn.server`. Verify the gateway loaded the updated CA, server certificate/key, tls-crypt key and CRL. Use a valid test client and a revoked test client to confirm actual
acceptance and rejection. Keep downloaded profiles in protected local files and
distribute them through the existing operator-approved channel.

Disabling a managed client adds its serial to the signed CRL. Re-enabling it
issues a fresh key and serial while retaining the prior revocation. For a passphrase-protected profile, supply a new passphrase when re-enabling the client.

## Synthetic migration tests

The test suite reproducibly generates an isolated synthetic EasyRSA-style PKI
using local OpenSSL, then tests disposable copies against a loopback HTTPS server
requiring client certificates. It never contacts management or gateway production
endpoints and removes its temporary files and listeners afterward.

```sh
PYTHONDONTWRITEBYTECODE=1 \
python3 -m unittest discover -s scripts/openvpn -p 'test_*.py'
```

An optional `SECRETHUB_EASYRSA_TEST_FIXTURE=/path/to/synthetic/easyrsa` override
can select an existing disposable synthetic fixture. Never point it at a real
PKI. The fixture contract is server `vpn.example.test`, active client
`live-device`, revoked client `older-device`, and the serials declared in the
test generator.

Tests cover selection, signed revocation retention, expiry and metadata
mismatches, encrypted key preservation, certificate-only mode, private password
prompts, key mismatches, verified HTTPS/mTLS and refusal of redirects.
