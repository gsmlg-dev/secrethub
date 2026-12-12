#!/usr/bin/env python3
"""Tests use disposable copies of an explicitly synthetic EasyRSA fixture only."""

import base64
import contextlib
import datetime
import http.server
import importlib.util
import io
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).with_name("import_easyrsa.py")
FIXTURE_OVERRIDE = os.environ.get("SECRETHUB_EASYRSA_TEST_FIXTURE")


def load_module():
    spec = importlib.util.spec_from_file_location("import_easyrsa", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def generate_fixture(directory):
    """Build the same synthetic inventory from scratch with local OpenSSL only."""
    migration = load_module()
    pki = directory / "pki"
    (pki / "private").mkdir(parents=True)
    (pki / "issued").mkdir()
    migration.openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                      "-nodes", "-keyout", pki / "private/ca.key", "-out", pki / "ca.crt", "-days", "1000",
                      "-subj", "/CN=Synthetic OpenVPN migration CA", "-addext", "basicConstraints=critical,CA:TRUE",
                      "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    rows = []
    records = [
        ("vpn.example.test", "670B01F9E4FF89D77C69C05D7F6F3A05", "serverAuth", "V"),
        ("older-device", "ABA0FEEC5E2BCEF0D178455CD37AA332", "clientAuth", "R"),
        ("live-device", "8F874BBDDB318B61C2DBABA548004791", "clientAuth", "V"),
    ]
    for name, identifier, purpose, state in records:
        request = directory / f"{name}.csr"
        cert = pki / "issued" / f"{name}.crt"
        extensions = directory / f"{name}.ext"
        extensions.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage={purpose}\n")
        migration.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                          "-keyout", pki / "private" / f"{name}.key", "-out", request, "-subj", f"/CN={name}")
        migration.openssl("x509", "-req", "-in", request, "-CA", pki / "ca.crt", "-CAkey", pki / "private/ca.key",
                          "-set_serial", "0x" + identifier, "-days", "825", "-extfile", extensions, "-out", cert)
        metadata = migration.certificate(cert)
        expiry = metadata["not_after"].strftime("%y%m%d%H%M%SZ")
        revoked = datetime.datetime.now(datetime.timezone.utc).strftime("%y%m%d%H%M%SZ") if state == "R" else ""
        rows.append(f"{state}\t{expiry}\t{revoked}\t{identifier}\tunknown\t/CN={name}\n")
    (pki / "index.txt").write_text("".join(rows))
    (pki / "serial").write_text("1000\n")
    (pki / "crlnumber").write_text("01\n")
    config = directory / "openssl.cnf"
    config.write_text(f"""[ca]
default_ca=issuer
[issuer]
database={pki / 'index.txt'}
serial={pki / 'serial'}
crlnumber={pki / 'crlnumber'}
new_certs_dir={pki / 'issued'}
certificate={pki / 'ca.crt'}
private_key={pki / 'private/ca.key'}
default_md=sha256
default_crl_days=365
policy=policy
[policy]
commonName=supplied
""")
    migration.openssl("ca", "-batch", "-config", config, "-gencrl", "-out", pki / "crl.pem")
    (directory / "tls-crypt.key").write_text("-----BEGIN OpenVPN Static key V1-----\n" + "a" * 32 + "\n" + ("b" * 32 + "\n") * 15 + "-----END OpenVPN Static key V1-----\n")


class MigrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if FIXTURE_OVERRIDE:
            cls.fixture = pathlib.Path(FIXTURE_OVERRIDE).resolve()
            if not cls.fixture.is_dir():
                raise RuntimeError("The explicitly supplied synthetic fixture is unavailable")
        else:
            temporary = tempfile.TemporaryDirectory(prefix="secrethub-openvpn-tests-")
            cls.addClassCleanup(temporary.cleanup)
            cls.fixture = pathlib.Path(temporary.name)
            generate_fixture(cls.fixture)

    def setUp(self):
        self.migration = load_module()
        self.temporary = tempfile.TemporaryDirectory(prefix="migration-test-", dir=self.fixture)
        self.addCleanup(self.temporary.cleanup)
        self.directory = pathlib.Path(self.temporary.name)
        self.pki = self.directory / "pki"
        shutil.copytree(self.fixture / "pki", self.pki)
        self.tls_key = self.directory / "tls-crypt.key"
        shutil.copyfile(self.fixture / "tls-crypt.key", self.tls_key)

    def inventory(self):
        return self.migration.inventory(self.pki, "vpn.example.test")

    def payload(self, **options):
        return self.migration.payload(self.inventory(), self.tls_key, 1294, **options)

    def encrypt(self, path):
        original = path.read_bytes()
        result = subprocess.run(["openssl", "pkey", "-in", str(path), "-aes-256-cbc", "-passout", "stdin"],
                                input=b"synthetic-test-password\n", capture_output=True, check=True)
        path.write_bytes(result.stdout)
        self.assertNotEqual(original, result.stdout)
        return result.stdout.decode()

    def issue(self, name, serial, days=2):
        key = self.pki / "private" / f"{name}.key"
        request = self.directory / f"{name}.csr"
        cert = self.pki / "issued" / f"{name}.crt"
        self.migration.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                               "-keyout", key, "-out", request, "-subj", f"/CN={name}")
        extensions = self.directory / "client.ext"
        extensions.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
        if days < 0:
            database = self.directory / "expired-index"
            database.write_text("")
            serial_file = self.directory / "expired-serial"
            serial_file.write_text(serial + "\n")
            config = self.directory / "expired-openssl.cnf"
            config.write_text(f"[ca]\ndefault_ca=issuer\n[issuer]\ndatabase={database}\nserial={serial_file}\nnew_certs_dir={self.directory}\ncertificate={self.pki / 'ca.crt'}\nprivate_key={self.pki / 'private/ca.key'}\ndefault_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n[client]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n")
            now = datetime.datetime.now(datetime.timezone.utc)
            self.migration.openssl("ca", "-batch", "-notext", "-config", config, "-in", request, "-out", cert,
                                   "-extensions", "client", "-startdate", (now - datetime.timedelta(days=2)).strftime("%y%m%d%H%M%SZ"),
                                   "-enddate", (now - datetime.timedelta(days=1)).strftime("%y%m%d%H%M%SZ"))
        else:
            self.migration.openssl("x509", "-req", "-in", request, "-CA", self.pki / "ca.crt", "-CAkey", self.pki / "private/ca.key",
                                   "-set_serial", f"0x{serial}", "-days", days, "-extfile", extensions, "-out", cert)
        metadata = self.migration.certificate(cert)
        expiry = metadata["not_after"].strftime("%y%m%d%H%M%SZ")
        with (self.pki / "index.txt").open("a") as index:
            index.write(f"V\t{expiry}\t\t{serial}\tunknown\t/CN={name}\n")
        return metadata

    def test_password_prompt_never_falls_back_to_echoing_input(self):
        with mock.patch.object(self.migration.getpass, "getpass", side_effect=self.migration.getpass.GetPassWarning("no terminal")):
            with self.assertRaises(self.migration.MigrationError):
                self.migration.prompt_password("Synthetic key passphrase: ")

    def test_index_dates_use_x509_utc_pivot_and_generalized_time(self):
        self.assertEqual(self.migration.index_date("500101000000Z").year, 1950)
        self.assertEqual(self.migration.index_date("20500101000000Z").year, 2050)

    def test_preflight_selects_active_clients_and_preserves_signed_revocations(self):
        found = self.inventory()
        self.assertEqual([item["name"] for item in found["clients"]], ["live-device"])
        self.assertEqual(found["summary"]["skipped_server"], 1)
        self.assertEqual(found["summary"]["revoked_serials"], 1)
        self.assertEqual(found["revoked_serials"], ["ABA0FEEC5E2BCEF0D178455CD37AA332"])

    def test_metadata_preflight_does_not_read_private_keys_tls_crypt_or_network(self):
        read = pathlib.Path.read_bytes
        def guarded(path):
            self.assertNotEqual(path.suffix, ".key")
            return read(path)
        with mock.patch.object(pathlib.Path, "read_bytes", guarded), mock.patch.object(self.migration, "send_import") as send:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                result = self.migration.main(["preflight", "--pki", str(self.pki), "--server-name", "vpn.example.test"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["selected_clients"], 1)
        self.assertNotIn("BEGIN", output.getvalue())
        send.assert_not_called()

    def test_skips_expired_index_rows_without_requiring_retired_files(self):
        self.issue("expired-device", "1001", days=-1)
        (self.pki / "issued/expired-device.crt").unlink()
        (self.pki / "private/expired-device.key").unlink()
        found = self.inventory()
        self.assertEqual(found["summary"]["skipped_expired"], 1)
        self.assertEqual([item["name"] for item in found["clients"]], ["live-device"])

    def test_refuses_index_and_certificate_serial_cn_or_expiry_disagreement(self):
        index = self.pki / "index.txt"
        index.write_text(index.read_text().replace("8F874BBDDB318B61C2DBABA548004791", "AA"))
        with self.assertRaisesRegex(self.migration.MigrationError, "disagrees"):
            self.inventory()

    def test_refuses_duplicate_serial_or_active_name(self):
        index = self.pki / "index.txt"
        original = index.read_text()
        index.write_text(original + original.splitlines()[-1] + "\n")
        with self.assertRaisesRegex(self.migration.MigrationError, "Duplicate"):
            self.inventory()
        index.write_text(original + original.splitlines()[-1].replace("8F874BBDDB318B61C2DBABA548004791", "BB") + "\n")
        with self.assertRaises(self.migration.MigrationError):
            self.inventory()

    def test_refuses_unsigned_index_revocations_missing_from_crl(self):
        with (self.pki / "index.txt").open("a") as index:
            index.write("R\t290316003957Z\t261212003959Z\t1234\tunknown\t/CN=retired-device\n")
        with self.assertRaisesRegex(self.migration.MigrationError, "omits an index revocation"):
            self.inventory()

    def test_refuses_a_crl_with_an_invalid_signature(self):
        path = self.pki / "crl.pem"
        der = bytearray(base64.b64decode("".join(path.read_text().splitlines()[1:-1])))
        der[-1] ^= 1
        encoded = base64.b64encode(der).decode()
        path.write_text("-----BEGIN X509 CRL-----\n" + "\n".join(encoded[offset:offset + 64] for offset in range(0, len(encoded), 64)) + "\n-----END X509 CRL-----\n")
        with self.assertRaises(self.migration.MigrationError):
            self.inventory()

    def test_refuses_expired_crl(self):
        with self.assertRaisesRegex(self.migration.MigrationError, "CRL is not current"):
            self.migration.inventory(self.pki, "vpn.example.test", now=datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=500))

    def test_certificate_only_omits_keys_explicitly_and_missing_keys_otherwise_fail(self):
        (self.pki / "private/live-device.key").unlink()
        body = self.payload(certificate_only=True)
        self.assertEqual(list(body["clients"][0]), ["certificate"])
        with self.assertRaises(self.migration.MigrationError):
            self.payload()

    def test_encrypted_client_keys_remain_encrypted_and_require_explicit_password_mode(self):
        path = self.pki / "private/live-device.key"
        encrypted = self.encrypt(path)
        with self.assertRaisesRegex(self.migration.MigrationError, "explicit interactive"):
            self.payload()
        prompt = mock.Mock(return_value="synthetic-test-password")
        body = self.payload(prompt_keys=True, prompt=prompt)
        self.assertEqual(body["clients"][0]["private_key"], encrypted)
        self.assertEqual(body["clients"][0]["password"], "synthetic-test-password")
        self.assertEqual(path.read_text(), encrypted)
        prompt.assert_called_once()

    def test_encrypted_ca_is_preserved_and_passphrase_never_uses_argv(self):
        encrypted = self.encrypt(self.pki / "private/ca.key")
        original = self.migration.subprocess.run
        def guarded(args, **options):
            self.assertNotIn("synthetic-test-password", " ".join(args))
            return original(args, **options)
        with mock.patch.object(self.migration.subprocess, "run", side_effect=guarded):
            body = self.payload(prompt_keys=True, prompt=lambda _: "synthetic-test-password")
        self.assertEqual(body["ca_private_key"], encrypted)
        self.assertEqual(body["password"], "synthetic-test-password")

    def test_wrong_client_password_and_mismatched_keys_fail_before_network(self):
        self.encrypt(self.pki / "private/live-device.key")
        with self.assertRaises(self.migration.MigrationError):
            self.payload(prompt_keys=True, prompt=lambda _: "wrong-password")
        shutil.copyfile(self.pki / "private/vpn.example.test.key", self.pki / "private/live-device.key")
        with self.assertRaisesRegex(self.migration.MigrationError, "does not match"):
            self.payload()

    def test_encrypted_server_key_is_not_silently_decrypted(self):
        encrypted = self.encrypt(self.pki / "private/vpn.example.test.key")
        with self.assertRaisesRegex(self.migration.MigrationError, "encrypted server keys are unsupported"):
            self.payload(prompt_keys=True, prompt=lambda _: "synthetic-test-password")
        self.assertEqual((self.pki / "private/vpn.example.test.key").read_text(), encrypted)

    @contextlib.contextmanager
    def management(self, redirect=False, wrong_hostname=False):
        key = self.directory / "https.key"
        request = self.directory / "https.csr"
        cert = self.directory / "https.crt"
        extensions = self.directory / "https.ext"
        names = "DNS:other.example.test" if wrong_hostname else "DNS:localhost,IP:127.0.0.1"
        extensions.write_text("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=" + names + "\n")
        self.migration.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                               "-keyout", key, "-out", request, "-subj", "/CN=localhost")
        self.migration.openssl("x509", "-req", "-in", request, "-CA", self.pki / "ca.crt", "-CAkey", self.pki / "private/ca.key",
                               "-set_serial", "0x1002", "-days", "1", "-extfile", extensions, "-out", cert)
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass
            def do_GET(self):
                if self.path != "/v1/sys/csrf-token":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Set-Cookie", "session=fixture; Secure; HttpOnly; Path=/")
                self.end_headers()
                self.wfile.write(b'{"csrf_token":"fixture-csrf-token"}')
            def do_POST(self):
                if self.headers.get("Cookie") != "session=fixture" or self.headers.get("X-CSRF-Token") != "fixture-csrf-token":
                    self.send_error(403)
                    return
                self.server.requests.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(307 if redirect else 201)
                if redirect:
                    self.send_header("Location", "/must-not-follow")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data":{"imported":true}}')
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.requests = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(self.pki / "ca.crt")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server, f"https://localhost:{server.server_port}"
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())

    def send(self, url, body, ca=True):
        return self.migration.send_import(url, body, str(self.pki / "issued/live-device.crt"),
                                         str(self.pki / "private/live-device.key"),
                                         str(self.pki / "ca.crt") if ca else None)

    def test_real_https_mtls_sends_one_transaction_and_checks_server_trust(self):
        body = self.payload()
        with self.management() as (server, url):
            with self.assertRaises(self.migration.MigrationError):
                self.send(url, body, ca=False)
            self.assertEqual(server.requests, [])
            self.send(url, body)
            self.assertEqual(len(server.requests), 1)
            path, received = server.requests[0]
            self.assertEqual(path, self.migration.ENDPOINT)
            self.assertEqual(received, body)
            self.assertEqual(len(received["clients"]), 1)
            self.assertEqual(len(received["revoked_serials"]), 1)

    def test_real_https_checks_hostname_and_server_requires_a_client_certificate(self):
        with self.management(wrong_hostname=True) as (server, url):
            with self.assertRaises(self.migration.MigrationError):
                self.send(url, self.payload())
            self.assertEqual(server.requests, [])
        with self.management() as (server, url):
            with self.assertRaises(self.migration.MigrationError):
                self.migration.send_import(url, self.payload(), str(self.pki / "issued/vpn.example.test.crt"),
                                           str(self.pki / "private/vpn.example.test.key"), str(self.pki / "ca.crt"))
            self.assertEqual(server.requests, [])

    def test_redirects_are_never_followed(self):
        with self.management(redirect=True) as (server, url):
            with self.assertRaisesRegex(self.migration.MigrationError, "redirects are refused"):
                self.send(url, self.payload())
            self.assertEqual(len(server.requests), 1)

    def test_non_https_and_credential_bearing_urls_are_refused_before_reading_keys(self):
        for url in ["http://localhost", "https://operator:password@localhost", "https://localhost/path", "https://localhost?secret=value"]:
            with self.assertRaisesRegex(self.migration.MigrationError, "credential-free HTTPS"):
                self.send(url, {})

    def test_cli_errors_do_not_print_private_material(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.migration.main(["import", "--pki", str(self.pki), "--server-name", "vpn.example.test"])
        self.assertEqual(result, 1)
        self.assertNotIn("BEGIN", out.getvalue() + err.getvalue())
        self.assertNotIn(self.tls_key.read_text(), out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
