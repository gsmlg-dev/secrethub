#!/usr/bin/env python3
"""Preflight or atomically import a local EasyRSA PKI into SecretHub over HTTPS mTLS.

Only preflight metadata is printed. Keys, passphrases, request bodies and profiles
are never written, logged or placed in subprocess arguments.
"""

import argparse
import datetime
import getpass
import http.cookiejar
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import warnings

CLIENT_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
HOST_NAME = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
ENDPOINT = "/admin/api/openvpn/authority/import"
MAX_FILE = 2 * 1024 * 1024


class MigrationError(Exception):
    """An operator-safe diagnostic, never raw OpenSSL or HTTP response text."""


def prompt_password(message):
    # getpass otherwise falls back to potentially echoing stdin when no TTY exists.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(message)
        except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
            raise MigrationError("A private interactive terminal is required for key passphrases.") from None


def openssl(*args, data=None, password=None):
    """Supply passwords over a private pipe, keeping them out of argv/env/files."""
    reader = writer = None
    try:
        command = ["openssl", *map(str, args)]
        options = {}
        if password is not None:
            if not isinstance(password, str) or "\n" in password or len(password.encode()) > 1024:
                raise MigrationError("Invalid key passphrase format.")
            reader, writer = os.pipe()
            os.write(writer, password.encode() + b"\n")
            os.close(writer)
            writer = None
            command.extend(["-passin", f"fd:{reader}"])
            options["pass_fds"] = (reader,)
        result = subprocess.run(command, input=data, capture_output=True, check=False,
                                timeout=20, env={**os.environ, "LC_ALL": "C"}, **options)
        if result.returncode:
            raise MigrationError("Local OpenSSL validation failed; no import was sent.")
        return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        raise MigrationError("Local OpenSSL is unavailable or timed out.") from None
    finally:
        if reader is not None:
            os.close(reader)
        if writer is not None:
            os.close(writer)


def read_file(path):
    try:
        if path.stat().st_size > MAX_FILE:
            raise MigrationError("A local PKI input exceeds the size limit.")
        return path.read_bytes()
    except OSError:
        raise MigrationError("A required local PKI input is unavailable.") from None


def serial(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{1,40}", value) or int(value, 16) == 0:
        raise MigrationError("Invalid certificate serial in local PKI metadata.")
    return format(int(value, 16), "X")


def date(value):
    try:
        return datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(value), datetime.timezone.utc)
    except (ValueError, OverflowError):
        raise MigrationError("Invalid PKI validity timestamp.") from None


def index_date(value):
    try:
        fmt = "%y%m%d%H%M%SZ" if len(value) == 13 else "%Y%m%d%H%M%SZ"
        parsed = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
        if len(value) == 13 and int(value[:2]) >= 50 and parsed.year >= 2000:
            parsed = parsed.replace(year=parsed.year - 100)
        return parsed
    except ValueError:
        raise MigrationError("Invalid EasyRSA index expiry.") from None


def certificate(path):
    raw = read_file(path)
    metadata = openssl("x509", "-noout", "-serial", "-startdate", "-enddate", "-subject",
                       "-nameopt", "sep_multiline,sname,utf8", data=raw).decode()
    values = dict(re.findall(r"^(serial|notBefore|notAfter)=(.*)$", metadata, re.MULTILINE))
    names = re.findall(r"^\s*CN\s*=\s*(.*?)\s*$", metadata, re.MULTILINE)
    if len(names) != 1 or len(values) != 3:
        raise MigrationError("Certificate must have exactly one common name and serial.")
    return {"name": names[0], "serial": serial(values["serial"]),
            "not_before": date(values["notBefore"]), "not_after": date(values["notAfter"]),
            "pem": openssl("x509", "-outform", "PEM", data=raw).decode(), "path": path}


def verify_leaf(item, ca, purpose):
    openssl("verify", "-CAfile", ca, "-no-CApath", "-no-CAstore", "-purpose", purpose, item["path"])
    constraints = openssl("x509", "-noout", "-ext", "basicConstraints", data=item["pem"].encode()).decode()
    usage = openssl("x509", "-noout", "-ext", "extendedKeyUsage", data=item["pem"].encode()).decode()
    expected = "TLS Web Client Authentication" if purpose == "sslclient" else "TLS Web Server Authentication"
    other = "TLS Web Server Authentication" if purpose == "sslclient" else "TLS Web Client Authentication"
    if "CA:FALSE" not in constraints or expected not in usage or other in usage:
        raise MigrationError("Certificate purpose is inconsistent with the declared client/server role.")


def inventory(pki, server_name, now=None):
    """Read certificates/index/signed CRL only; never open a private key or tls-crypt file."""
    pki = pathlib.Path(pki).resolve()
    if not HOST_NAME.fullmatch(server_name):
        raise MigrationError("Invalid declared server common name.")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    ca_path = pki / "ca.crt"
    ca = certificate(ca_path)
    if not ca["not_before"] <= now < ca["not_after"]:
        raise MigrationError("The authority certificate is not currently valid.")
    openssl("verify", "-check_ss_sig", "-CAfile", ca_path, "-no-CApath", "-no-CAstore", ca_path)
    constraints = openssl("x509", "-noout", "-ext", "basicConstraints", data=ca["pem"].encode()).decode()
    usage = openssl("x509", "-noout", "-ext", "keyUsage", data=ca["pem"].encode()).decode()
    if "CA:TRUE" not in constraints or "Certificate Sign" not in usage or "CRL Sign" not in usage:
        raise MigrationError("The authority must permit certificate and CRL signing.")
    crl_path = pki / "crl.pem"
    crl = read_file(crl_path).decode()
    openssl("crl", "-in", crl_path, "-noout", "-verify", "-CAfile", ca_path)
    crl_info = openssl("crl", "-in", crl_path, "-noout", "-text", "-lastupdate", "-nextupdate").decode()
    updates = dict(re.findall(r"^(lastUpdate|nextUpdate)=(.*)$", crl_info, re.MULTILINE))
    if len(updates) != 2 or not date(updates["lastUpdate"]) <= now < date(updates["nextUpdate"]):
        raise MigrationError("The signed CRL is not current; regenerate it locally before importing.")
    if re.search(r"Delta CRL|Issuing Distribution Point|Freshest CRL", crl_info, re.IGNORECASE):
        raise MigrationError("A complete issuer-wide CRL is required.")
    revoked = {serial(value.replace(":", "")) for value in re.findall(r"Serial Number:\s*([0-9A-Fa-f:]+)", crl_info)}
    rows = []
    seen_serials = set()
    for line in read_file(pki / "index.txt").decode().splitlines():
        if not line.strip():
            continue
        fields = line.split("\t", 5)
        if len(fields) != 6 or fields[0] not in {"V", "R", "E"}:
            raise MigrationError("Invalid EasyRSA index row.")
        status, expiry, _revoked_at, identifier, _filename, subject = fields
        identifier = serial(identifier)
        if identifier in seen_serials:
            raise MigrationError("Duplicate certificate serial in EasyRSA index.")
        seen_serials.add(identifier)
        if status == "R" and identifier not in revoked:
            raise MigrationError("Signed CRL omits an index revocation; regenerate it locally before importing.")
        names = re.findall(r"(?:^|/)CN=([^/]+)", subject)
        if len(names) != 1:
            raise MigrationError("Every index subject must contain exactly one common name.")
        rows.append({"status": status, "expires": index_date(expiry), "serial": identifier, "name": names[0]})

    clients, selected_names = [], set()
    skipped_expired = skipped_server = 0
    server = None
    for row in rows:
        if row["status"] == "R":
            continue
        if row["expires"] <= now or row["status"] == "E":
            skipped_expired += 1
            continue
        name = row["name"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", name):
            raise MigrationError("An index common name cannot safely identify its issued certificate.")
        path = pki / "issued" / f"{name}.crt"
        item = certificate(path)
        if item["name"] != name or item["serial"] != row["serial"] or item["not_after"] != row["expires"]:
            raise MigrationError("Issued certificate disagrees with EasyRSA index CN, serial or expiry.")
        if item["not_after"] <= now:
            skipped_expired += 1
            continue
        if name != server_name and not CLIENT_NAME.fullmatch(name):
            raise MigrationError("An active client common name is unsupported; resolve it before migration.")
        if not item["not_before"] <= now < item["not_after"] or item["serial"] in revoked:
            raise MigrationError("An active certificate is not currently usable or is already revoked.")
        if name == server_name:
            if server is not None:
                raise MigrationError("Multiple active certificates share the declared server common name.")
            verify_leaf(item, ca_path, "sslserver")
            server = item
            skipped_server += 1
        else:
            if name in selected_names:
                raise MigrationError("Multiple unexpired clients share a common name; resolve them before migration.")
            selected_names.add(name)
            verify_leaf(item, ca_path, "sslclient")
            clients.append(item)
    if server is None:
        raise MigrationError("The declared server certificate is absent or expired.")
    clients.sort(key=lambda item: item["name"])
    summary = {"server_name": server_name, "clients": [
        {"name": item["name"], "serial": item["serial"], "expires_at": item["not_after"].isoformat(),
         "key_file_present": (pki / "private" / f'{item["name"]}.key').is_file()} for item in clients],
        "selected_clients": len(clients), "skipped_server": skipped_server, "skipped_expired": skipped_expired,
        "revoked_serials": len(revoked), "ca_sha256": openssl("x509", "-noout", "-fingerprint", "-sha256", data=ca["pem"].encode()).decode().strip().split("=", 1)[1],
        "crl_next_update": date(updates["nextUpdate"]).isoformat()}
    return {"pki": pki, "ca": ca, "server": server, "clients": clients, "crl": crl,
            "revoked_serials": sorted(revoked, key=lambda value: int(value, 16)), "summary": summary}


def matching_key(path, item, prompt, allow_prompt, role):
    key = read_file(path).decode()
    if len(re.findall(r"-----BEGIN (?:ENCRYPTED |RSA |EC )?PRIVATE KEY-----", key)) != 1:
        raise MigrationError("A private key file must contain exactly one PEM key.")
    encrypted = "ENCRYPTED" in key
    if encrypted and (not allow_prompt or role == "server"):
        raise MigrationError("Encrypted key requires explicit interactive password mode; encrypted server keys are unsupported.")
    password = prompt(f"Passphrase for {role} key ({item['name']}): ") if encrypted else ""
    public = openssl("pkey", "-in", path, "-pubout", "-outform", "DER", password=password)
    certificate_public = openssl("x509", "-pubkey", "-noout", data=item["pem"].encode())
    expected = openssl("pkey", "-pubin", "-outform", "DER", data=certificate_public)
    if public != expected:
        raise MigrationError("A private key does not match its certificate.")
    return key, password if encrypted else None


def payload(found, tls_crypt_path, port, certificate_only=False, prompt_keys=False, prompt=prompt_password):
    if not 1 <= port <= 65535:
        raise MigrationError("Invalid OpenVPN server port.")
    pki = found["pki"]
    ca_key, password = matching_key(pki / "private/ca.key", found["ca"], prompt, prompt_keys, "CA")
    server_key, _ = matching_key(pki / "private" / f'{found["server"]["name"]}.key', found["server"], prompt, prompt_keys, "server")
    tls_crypt = read_file(pathlib.Path(tls_crypt_path)).decode()
    if not re.fullmatch(r"(?:\s*\#[^\r\n]*(?:\r?\n))*\s*-----BEGIN OpenVPN Static key V1-----\r?\n(?:[A-Fa-f0-9]{32}\r?\n){16}-----END OpenVPN Static key V1-----\s*", tls_crypt):
        raise MigrationError("Invalid local tls-crypt static key.")
    clients = []
    for item in found["clients"]:
        client = {"certificate": item["pem"]}
        if not certificate_only:
            key, key_password = matching_key(pki / "private" / f'{item["name"]}.key', item, prompt, prompt_keys, "client")
            client["private_key"] = key
            if key_password is not None:
                client["password"] = key_password
        clients.append(client)
    result = {"ca_certificate": found["ca"]["pem"], "ca_private_key": ca_key,
              "server_name": found["server"]["name"], "port": port,
              "server_certificate": found["server"]["pem"], "server_private_key": server_key,
              "tls_crypt_key": tls_crypt, "crl": found["crl"], "clients": clients,
              "revoked_serials": found["revoked_serials"]}
    if password is not None:
        result["password"] = password
    return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise MigrationError("Management redirects are refused; use the final verified HTTPS origin.")


def send_import(base_url, body, certificate_path, key_path, ca_file=None, prompt_keys=False, prompt=prompt_password):
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise MigrationError("Management URL must be a credential-free HTTPS origin.")
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    def management_password():
        if not prompt_keys:
            raise MigrationError("Encrypted management key requires explicit interactive password mode.")
        return prompt("Passphrase for management mTLS key: ")

    try:
        context.load_cert_chain(certificate_path, key_path, password=management_password)
        origin = base_url.rstrip("/")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        with opener.open(origin + "/v1/sys/csrf-token", timeout=15) as response:
            data = response.read(4097)
            session = json.loads(data) if response.status == 200 and len(data) <= 4096 else None
        token = session.get("csrf_token") if isinstance(session, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_=-]{1,1024}", token):
            raise MigrationError("The management endpoint did not supply a valid CSRF token.")
        request = urllib.request.Request(
            origin + ENDPOINT, data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "X-CSRF-Token": token},
        )
        with opener.open(request, timeout=30) as response:
            data = response.read(65537)
            if response.status != 201 or len(data) > 65536:
                raise MigrationError("Management import did not return a confirmed transaction result.")
            result = json.loads(data)
            confirmed = isinstance(result, dict) and isinstance(result.get("data"), dict) and result["data"].get("imported") is True
            if not confirmed:
                raise MigrationError("Management import did not return a confirmed transaction result.")
    except urllib.error.HTTPError as error:
        raise MigrationError(f"Management import refused (HTTP {error.code}); no response body was logged.") from None
    except (OSError, urllib.error.URLError, ValueError):
        raise MigrationError("Verified HTTPS management request failed; no credentials or response body were logged.") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["preflight", "import"])
    parser.add_argument("--pki", required=True, type=pathlib.Path)
    parser.add_argument("--server-name", default="vpn-servers.gsmlg.net")
    parser.add_argument("--port", type=int, default=1294)
    parser.add_argument("--tls-crypt", type=pathlib.Path)
    parser.add_argument("--management-url")
    parser.add_argument("--management-client-cert")
    parser.add_argument("--management-client-key")
    parser.add_argument("--management-ca")
    parser.add_argument("--certificate-only", action="store_true", help="Explicitly omit every client private key; profiles cannot be exported until keys are added.")
    parser.add_argument("--prompt-key-passwords", action="store_true", help="Interactively unlock encrypted CA/client/management keys; preserve encrypted client PEM.")
    args = parser.parse_args(argv)
    try:
        if not 1 <= args.port <= 65535:
            raise MigrationError("Invalid OpenVPN server port.")
        found = inventory(args.pki, args.server_name)
        if args.mode == "preflight":
            print(json.dumps({**found["summary"], "port": args.port}, indent=2, sort_keys=True))
            return 0
        if not all([args.tls_crypt, args.management_url, args.management_client_cert, args.management_client_key]):
            raise MigrationError("Import requires tls-crypt, management URL and management mTLS certificate/key paths.")
        body = payload(found, args.tls_crypt, args.port, args.certificate_only, args.prompt_key_passwords)
        send_import(args.management_url, body, args.management_client_cert, args.management_client_key,
                    args.management_ca, args.prompt_key_passwords)
        print(f"Authority and {len(body['clients'])} clients imported in one transaction; revoked serials retained: {len(body['revoked_serials'])}.")
        return 0
    except MigrationError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, UnicodeError, ValueError):
        print("Invalid or unavailable local PKI input; no sensitive content was logged.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
