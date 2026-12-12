# OpenVPN authority migration and operation

SecretHub manages the existing OpenVPN authority separately from its machine and
management client CAs. The management UI and import API remain behind Caddy's
mandatory management mTLS boundary.

## One-time EasyRSA import

Run `scripts/openvpn/import_easyrsa.py` locally with Python 3 and OpenSSL 3. Supply
an operator-prepared, protected local copy of the authoritative EasyRSA `pki/`
directory and the matching `tls-crypt.key`. Run it where the protected local PKI is available.

The local copy needs `ca.crt`, `crl.pem`, `index.txt`, `issued/<CN>.crt`, and, for a
complete import, `private/ca.key`, the server key, and active client keys. Keep the
copy protected with owner-only access. Do not place private material or generated
profiles in this repository, terminal logs, issue bodies or shell arguments.

The fleet uses server CN `vpn-servers.gsmlg.net` on UDP port `1294`. Override these only to match the actual imported server certificate and
listener. Existing profiles retain their CA, server identity, client serials and
tls-crypt key.

### Read-only metadata preflight

```sh
python3 scripts/openvpn/import_easyrsa.py preflight \
  --pki /protected/easyrsa/pki \
  --server-name vpn-servers.gsmlg.net \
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
  --server-name vpn-servers.gsmlg.net \
  --port 1294 \
  --management-url https://secrethub-admin.gsmlg.net \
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
