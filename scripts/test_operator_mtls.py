#!/usr/bin/env python3
"""Real Caddy mTLS + Bandit + PostgreSQL integration test with generated fixtures.

Run from the umbrella root on Linux with /proc and memfd support as non-root.
Requires Python 3.11+, cryptography (tested with 50), Caddy 2.10+, Elixir,
and PostgreSQL 16 initdb, pg_ctl and pg_dump in PATH. Add psql for --recovery-check.

    MIX_ENV=test mix deps.get
    MIX_ENV=test mix compile
    MIX_ENV=test python3 scripts/test_operator_mtls.py

Optional: build the CLI escript and run login, reads, renewal and revocation
through a loopback HTTP machine endpoint. Requires cached Hex/Rebar and deps.

    MIX_ENV=test python3 scripts/test_operator_mtls.py --real-cli

No existing DB, running SecretHub, CA, or device required. Only the isolated
loopback services created here are used. There are no remote service options.
"""

import argparse
import base64
import contextlib
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import queue
import re
import resource
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import tomllib
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

repo = Path(__file__).resolve().parents[1]
api = "/operator/v1"
der = serialization.Encoding.DER
pem = serialization.Encoding.PEM


def b64(raw):
    return base64.b64encode(raw).decode()


def url(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(ob):
    return json.dumps(ob, separators=(",", ":")).encode()


def spki(key):
    return key.public_key().public_bytes(
        der, serialization.PublicFormat.SubjectPublicKeyInfo
    )


# Unique synthetic markers, never printed even on failure.
push_markers = [secrets.token_hex(48) for _ in range(2)]
privacy_failures = set()


def scan_private(data, location):
    for marker in push_markers:
        if marker.encode() in data or marker.encode().hex().encode() in data:
            privacy_failures.add(location)


def keygen():
    return ec.generate_private_key(ec.SECP256R1())


def memory_file(resources, raw):
    # Caddy and OpenSSL require paths. Never write key material or certificates to disk.
    fd = os.memfd_create("sh-mtls-test")
    resources.callback(os.close, fd)
    if os.write(fd, raw) != len(raw):
        raise RuntimeError("incomplete anonymous file")
    os.lseek(fd, 0, os.SEEK_SET)
    return f"/proc/{os.getpid()}/fd/{fd}"


def free_ports():
    with contextlib.ExitStack() as handles:
        sockets = [handles.enter_context(socket.socket()) for _ in range(4)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextlib.contextmanager
def database(directory, resources, pgport):
    # Explicit allowlist: do not pass through DB URLs, socket paths, service flags,
    # shell credentials or any configured operator or production secrets.
    safe_keys = ["PATH", "MIX_HOME", "HEX_HOME", "LANG", "LD_LIBRARY_PATH"]
    env = {k: os.environ[k] for k in safe_keys if k in os.environ}
    data = directory / "postgres"
    user = "fixture_" + secrets.token_hex(8)
    password = secrets.token_hex(32)
    env.update(HOME=str(directory), ERL_CRASH_DUMP=os.devnull, ERL_FLAGS="+S 4:4")

    def quiet(*args):
        subprocess.run(
            args,
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=45,
        )

    quiet(
        "initdb",
        "-D",
        str(data),
        "-U",
        user,
        "-E",
        "UTF-8",
        "--locale=C",
        "--auth=scram-sha-256",
        "--pwfile=" + memory_file(resources, (password + "\n").encode()),
    )
    pg_log = memory_file(resources, b"")
    pg = ["pg_ctl", "-D", str(data), "-w"]
    try:
        quiet(
            *pg,
            "-l",
            pg_log,
            "-o",
            f"-c listen_addresses='127.0.0.1' -p {pgport} -k ''",
            "start",
        )
        yield dict(
            env,
            SECRETHUB_ROLE="core",
            MIX_ENV="test",
            MIX_TEST_PARTITION="_mtls_" + secrets.token_hex(6),
            PGUSER=user,
            PGPASSWORD=password,
            TEST_DB_POOL_SIZE="8",
            PG_TEST_DIR=str(data),
            DATABASE_HOST="127.0.0.1",
            DATABASE_PORT=str(pgport),
            DATABASE_TEST_URL=f"postgresql://127.0.0.1:{pgport}",
        )
    finally:
        if (data / "postmaster.pid").exists():
            quiet(*pg, "stop", "-m", "fast")
            scan_private(Path(pg_log).read_bytes(), "database-log")


def common_name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def sign(key, header, payload):
    data = (header + "." + payload).encode("ascii")
    r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return data.decode() + "." + url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def cert(d, name, issuer=None, server=False, expired=False):
    now = datetime.datetime.now(datetime.UTC)
    key = keygen()
    ident = common_name("localhost" if server else name)
    ca = issuer is None
    subject = ident if ca else issuer[1].subject
    issuer_key = key if ca else issuer[0]
    builder = (
        x509.CertificateBuilder()
        .subject_name(ident)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(
            now - datetime.timedelta(minutes=1)
            if expired
            else now + datetime.timedelta(days=2 if ca else 1)
        )
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if not ca:
        usage = (
            ExtendedKeyUsageOID.SERVER_AUTH
            if server
            else ExtendedKeyUsageOID.CLIENT_AUTH
        )
        builder = builder.add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        if server:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
    crt = builder.sign(issuer_key, hashes.SHA256())
    d[name + ".crt"] = memory_file(d["resources"], crt.public_bytes(pem))
    if not ca:
        d[name + ".key"] = memory_file(
            d["resources"],
            key.private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ),
        )
    return key, crt


# All test control runs on stdin/stdout in the local child, never via a listener.
driver = r"""
alias SecretHub.Core.{Repo, Audit}
alias SecretHub.Core.Auth.{AppRole, CliAccess}
alias SecretHub.Core.Operator.{Enrollment, Operation, Push}
alias SecretHub.Core.Vault.SealState
alias SecretHub.Shared.Crypto.Shamir
alias SecretHub.Web.OperatorEndpoint
# Refuse any existing database or non-loopback config. Verify the identity
# of this invocation's private cluster before migrating or writing fixtures.
cfg = Repo.config()
true = cfg[:hostname] == "127.0.0.1" and is_nil(cfg[:socket_dir])
true = cfg[:port] == String.to_integer(System.fetch_env!("DATABASE_PORT"))
true = cfg[:username] == System.fetch_env!("PGUSER")
true = cfg[:database] == "secrethub_test" <> System.fetch_env!("MIX_TEST_PARTITION")

{:ok, probe} =
  Postgrex.start_link(
    hostname: "127.0.0.1",
    port: cfg[:port],
    username: cfg[:username],
    password: cfg[:password],
    database: "postgres"
  )

path = System.fetch_env!("PG_TEST_DIR")
%{rows: [[^path]]} = Postgrex.query!(probe, "SELECT current_setting('data_directory')", [])
GenServer.stop(probe)
:ok = Repo.__adapter__().storage_up(cfg)
{:ok, _} = Repo.start_link()
Ecto.Migrator.run(Repo, :up, all: true, log: false)
{:ok, _} = SealState.start_link()
conf = OperatorEndpoint.config(:operator)
true = conf.push_enabled
%{providers: %{"ios" => %{mode: :apns, environment: "sandbox"}}} = settings = Push.config()
# Override only in this throwaway process, before any enrollment or domain writes.
Application.put_env(:secrethub_core, :operator_push,
  %{settings | providers: %{"ios" => %{environment: "sandbox", mode: :capture, pid: self()}}})

Stream.repeatedly(fn -> SealState.status().state end)
|> Enum.find(fn state ->
  if state == :loading, do: Process.sleep(5)
  state != :loading
end)

{:ok, [a, b, c | _]} = SealState.initialize(5, 3)
IO.puts("@READY")

IO.stream(:stdio, :line)
|> Enum.each(fn line ->
  m = Jason.decode!(line)

  result =
    case m["command"] do
      "invite" ->
        Enrollment.invite(conf)

      "register" ->
        with {:ok, keys} <- Enrollment.review(conf, m["id"], m["proof"]),
             true <- keys.key_id == m["ka"] and keys.kt_sha256 == m["kt"] do
          Enrollment.register(conf, m["id"], m["proof"], m["leaf"], %{
            ka: m["ka"],
            kt: m["kt"],
            grants: m["grants"],
            allow: true
          })
        end

      "revoke" ->
        Enrollment.revoke(conf, m["id"])

      "mobile-a" ->
        {:ok, Shamir.encode_share(a)}

      "web" ->
        SealState.unseal(b)

      "mobile-c" ->
        {:ok, Shamir.encode_share(c)}

      "cli_server" ->
        endpoint = SecretHub.Web.MachineEndpoint
        cfg = Application.fetch_env!(:secrethub_web, endpoint)
        http = [ip: {127, 0, 0, 1}, port: m["port"]]
        Application.put_env(:secrethub_web, endpoint, Keyword.merge(cfg, server: true, http: http))
        {:ok, _} = endpoint.start_link()
        true = endpoint.config(:server)
        {:ok, policy} = SecretHub.Core.Policies.create_policy(%{
          name: "read-lab-public",
          policy_document: %{
            "version" => "1.0",
            "allowed_operations" => ["read"],
            "allowed_secrets" => [
              "secret/data/lab/public", "secret/metadata/", "secret/metadata/lab/public"
            ]
          }
        })
        {:ok, _} = AppRole.create_role("smoke-test", policies: [policy.name])
        for key <- ["public", "private"] do
          {:ok, _} = SecretHub.Core.Secrets.create_secret(%{
            "name" => "lab-" <> key,
            "secret_path" => "lab." <> key,
            "secret_data" => %{"value" => "fixture-" <> key}
          })
        end
        {:ok, true}

      "check_delivery" ->
        :ok = Push.Outbox.drain()
        [row] = Repo.all(Push.Delivery)
        true = row.state == "sent"
        id = row.id
        receive do
          {:operator_push, ^id} -> :ok
        after
          1_000 -> raise "missing notification"
        end
        :ok = Push.Outbox.drain()
        receive do
          {:operator_push, _} -> raise "duplicate notification"
        after
          0 -> {:ok, true}
        end

      "check_claim" ->
        [request] = CliAccess.list_visible()
        true = not is_nil(request.consumed_at)
        {:error, :already_consumed} = CliAccess.poll_request(request.request_id)
        {:ok, true}

      "cli" ->
        {:ok, _} = AppRole.create_role("smoke-test", policies: [])
        {:ok, pending} = CliAccess.create_request(%{"client_name" => "test-cli"}, "192.0.2.1")
        Process.put(:pending_cli, pending.request_id)
        {:ok, %{id: pending.id, code: pending.user_code}}

      "claim" ->
        id = Process.get(:pending_cli)
        {:approved, %{token: token}} = CliAccess.poll_request(id)
        {:error, :already_consumed} = CliAccess.poll_request(id)
        {:ok, %{token: renewed}} = AppRole.renew_token(token)
        Process.put(:cli_tokens, [token, renewed])
        {:ok, true}

      "revoked" ->
        for token <- Process.get(:cli_tokens) do
          {:error, _} = AppRole.verify_token(token)
          {:error, _} = AppRole.renew_token(token)
        end
        {:ok, true}

      "check" ->
        {:ok, :valid} = Audit.verify_chain()
        {:ok, _} = SealState.get_master_key()
        {:ok, Enum.map(Repo.all(Operation), &Map.take(&1, [:state, :result, :action]))}
    end

  response =
    case result do
      {:ok, payload} -> %{ok: payload}
      {:error, reason} when is_atom(reason) -> %{error: reason}
      _ -> %{error: "invalid"}
    end

  IO.puts("@REPLY " <> Jason.encode!(response))
end)
"""


def wait_for(port, proc):
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError("listener stopped before readiness")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.35):
                return
        except OSError:
            time.sleep(0.08)
    raise TimeoutError(port)


@contextlib.contextmanager
def child(args, cwd, env):
    proc = subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    inbox = queue.Queue()

    def listen():
        for line in proc.stdout:
            scan_private(line.encode(), Path(args[0]).name + "-output")
            if re.fullmatch(r"CLI Access Code: [A-Z2-7]{6}", line.rstrip()):
                inbox.put(line.split()[-1])
            elif line.startswith("@"):
                inbox.put(line.rstrip())
            elif line.startswith("** ("):
                # Untrusted process diagnostics never reach the console.
                inbox.put("CHILD_ERROR")
        inbox.put("EXIT")

    reader = threading.Thread(target=listen, daemon=True)
    reader.start()
    try:
        yield proc, inbox
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=1)
        proc.stdout.close()
        proc.stdin.close()


def receive(inbox):
    answer = inbox.get(timeout=60)
    if answer in ("EXIT", "CHILD_ERROR"):
        raise RuntimeError("isolated service failed during the integration test")
    return answer


def client(d, name):
    ctx = ssl.create_default_context(cafile=d["server-ca.crt"])
    if name:
        ctx.load_cert_chain(d[name + ".crt"], d[name + ".key"])
    return http.client.HTTPSConnection("localhost", port, timeout=12, context=ctx)


def request(conn, path, status=200, method="GET", body=None, headers=None):
    h = dict(headers or {})
    if body is not None:
        h["Content-Type"] = "application/json"
    conn.request(
        method, path, body=encode(body) if body is not None else None, headers=h
    )
    resp = conn.getresponse()
    raw = resp.read()
    scan_private(raw, "http-response")
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = {}
    scan_private(encode(parsed), "http-response")
    if resp.status != status:
        raise AssertionError(
            (method, path, status, resp.status, parsed.get("error", {}).get("code"))
        )
    if status == 200:
        assert resp.getheader("Cache-Control") == "no-store"
        assert uuid.UUID(parsed["request_trace_id"]).version == 4
        return parsed["data"], resp.getheader("Set-Cookie")
    return parsed.get("error", {}).get("code")


def enroll(d, admin, name, pair, root_hash):
    kt, leaf = pair
    ka = keygen()
    invitation = admin("invite")
    src = invitation["source"]
    assert sha(src.encode())[:8].upper() == invitation["code"]
    info = json.loads(src)
    assert info["origin"] == origin and info["environment_id"] == "lab"
    assert info["server_trust"]["ca_sha256"] == root_hash
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(common_name(name))
        .sign(kt, hashes.SHA256())
    )
    data = {k: info[k] for k in ("pair_id", "environment_id", "nonce")}
    data.update(device_label=name)
    claims = dict(
        data,
        v=1,
        invitation_sha256=sha(src.encode()),
        kt_sha256=sha(spki(kt)),
        ka_sha256=sha(spki(ka)),
    )
    proof = sign(
        ka, url(encode({"alg": "ES256", "typ": "sh-pair-v1+jws"})), url(encode(claims))
    )
    data.update(
        ka_spki_der=b64(spki(ka)), kt_csr_der=b64(csr.public_bytes(der)), proof=proof
    )
    client_leaf = b64(leaf.public_bytes(der))
    grants = (
        [
            "inbox.read", "access.read", "cli.decide", "cli.revoke",
            "device.read", "device.revoke", "pki.read", "audit.read", "push.self",
        ]
        if name == "mobile-a"
        else []
    )
    enrolled = admin(
        "register",
        id=info["pair_id"],
        proof=encode(data).decode(),
        kt=sha(spki(kt)),
        ka=sha(spki(ka)),
        leaf=client_leaf,
        grants=grants,
    )
    assert enrolled["leaf_sha256"] == sha(leaf.public_bytes(der)) and enrolled[
        "key_id"
    ] == sha(spki(ka))
    assert (
        enrolled["kt_sha256"] == sha(spki(kt))
        and enrolled["pair_id"] == info["pair_id"]
    )
    assert (
        enrolled["capabilities"] == ["status.read", "vault.contribute"] + grants
        and enrolled["client_leaf_der"] == client_leaf
    )
    return client(d, name), ka, enrolled


def boot(phone, state):
    conn, _, reg = phone
    bootstrap, cookie = request(
        conn,
        api + "/bootstrap",
        headers={"X-SH-Verified-Leaf": "0" * 64, "X-SH-Operator-Proxy": "bad"},
    )
    assert bootstrap["device_state"] == state
    for key in [
        "device_id",
        "capabilities",
        "pair_id",
        "leaf_sha256",
        "key_id",
        "environment_id",
    ]:
        assert bootstrap[key] == reg[key]
    assert cookie.startswith("__Host-sh_operator=")
    assert all(
        key in cookie.lower()
        for key in ("secure", "samesite=strict", "httponly", "path=/")
    )
    return bootstrap, {
        "Cookie": cookie.split(";")[0],
        "X-CSRF-Token": bootstrap["csrf_token"],
    }


def challenge(phone, share=None):
    conn, ka, reg = phone
    activation = share is None
    bootstrap, csrf = boot(phone, "pending" if activation else "active")
    action = "device.activate" if activation else "vault.contribute"
    if activation:
        assert request(conn, api + "/status", 403) == "forbidden"
        target = {"kind": "device", "id": reg["device_id"]}
        revision = {"device_version": bootstrap["device_version"]}
        preview = {
            k: reg[k] for k in ["pair_id", "capabilities", "ka_sha256", "leaf_sha256"]
        }
    else:
        status = request(conn, api + "/status")[0]
        assert (
            status["sealed"]
            and status["initialized"]
            and status["state"] == "sealed"
            and not status["recovery_required"]
        )
        assert (
            status["environment_id"] == "lab"
            and status["node_ref"] == "core-1"
            and status["vault_ref"] == "vault-1"
        )
        assert uuid.UUID(status["epoch"]).version == 4
        assert len(dec(status["share_generation"])) == 16 and status[
            "share_generation"
        ] == url(dec(share.split("secrethub-share-")[1])[6:22])
        target = {"kind": "vault", "id": status["vault_ref"]}
        revision = {k: status[k] for k in ["epoch", "revision"]}
        preview = {
            k: status[k]
            for k in [
                "vault_ref",
                "node_ref",
                "epoch",
                "revision",
                "share_generation",
                "progress",
                "threshold",
                "total_shares",
            ]
        }
    opid = str(uuid.uuid4())
    expected = {
        "client_operation_id": opid,
        "action": action,
        "target": target,
        "expected_revision": revision,
    }
    if not activation:
        salt = secrets.token_bytes(32)
        expected["input_commitment"] = url(
            hashlib.sha256(b"sh-v1/vault.contribute/" + salt + share.encode()).digest()
        )
    body = dict(expected, options={})
    assert request(conn, api + "/challenges", 403, "POST", body) == "csrf_invalid"
    assert (
        request(conn, api + "/challenges", 400, "POST", [], csrf) == "invalid_request"
    )
    ch = request(conn, api + "/challenges", 200, "POST", body, csrf)[0]
    assert set(ch) == {"challenge_id", "protected_b64", "payload_b64", "expires_at"}
    h, p = ch["protected_b64"], ch["payload_b64"]
    assert json.loads(dec(h)) == {
        "alg": "ES256",
        "typ": "sh-operator-v1+jws",
        "kid": reg["key_id"],
    }
    claims = json.loads(dec(p))
    expected.update(
        v=1,
        aud=origin + api,
        environment_id="lab",
        device_id=reg["device_id"],
        device_version=bootstrap["device_version"],
        leaf_sha256=reg["leaf_sha256"],
        challenge_id=ch["challenge_id"],
        preview=preview,
    )
    for key, value in expected.items():
        assert claims[key] == value, key
    assert set(claims) - set(expected) == {"nonce", "iat", "exp", "effect_digest"}
    assert re.fullmatch("[0-9a-f]{64}", claims["effect_digest"])
    assert len(dec(claims["nonce"])) == 32 and 0 < claims["exp"] - claims["iat"] <= 90
    assert claims["iat"] <= int(time.time()) < claims["exp"]
    assert uuid.UUID(ch["challenge_id"]).version == 4
    decision = {"challenge_id": ch["challenge_id"], "compact_jws": sign(ka, h, p)}
    if not activation:
        decision["secret_input"] = {"salt_b64": url(salt), "value": share}
        wrong = dict(
            decision,
            secret_input={"salt_b64": url(secrets.token_bytes(32)), "value": share},
        )
        assert (
            request(conn, api + "/decisions", 403, "POST", wrong, csrf)
            == "invalid_proof"
        )
    bad = dict(decision, compact_jws=sign(keygen(), h, p))
    assert request(conn, api + "/decisions", 403, "POST", bad, csrf) == "invalid_proof"
    return csrf, decision, opid, action


def push_decision(phone, token=None):
    c, ka, reg = phone
    _, csrf = boot(phone, "active")
    status = request(c, api + "/push")[0]
    assert status["ios"] == "sandbox" and status["android"] is None
    destination = {"platform": "ios", "app_id": "app.gsmlg.secrethub", "environment": "sandbox"}
    action = "push.bind" if token else "push.unbind"
    op = str(uuid.uuid4())
    payload = {
        "action": action, "client_operation_id": op,
        "target": {"kind": "device", "id": reg["device_id"]},
        "expected_revision": {"revision": status["revision"]},
        "options": dict(destination, token_sha256=sha(token.encode())) if token else {},
    }
    challenge = request(c, api + "/challenges", 200, "POST", payload, csrf)[0]
    h, p = challenge["protected_b64"], challenge["payload_b64"]
    claims = json.loads(dec(p))
    assert all(claims[k] == v for k, v in payload.items())
    assert claims["preview"] == dict(destination, state=status["state"])
    assert claims["aud"] == origin + api and claims["device_id"] == reg["device_id"]
    scan_private(dec(p), "challenge")
    decision = {"challenge_id": challenge["challenge_id"], "compact_jws": sign(ka, h, p)}
    if token:
        wrong = dict(decision, push_token=secrets.token_hex(48))
        assert request(c, api + "/decisions", 403, "POST", wrong, csrf) == "invalid_proof"
        decision["push_token"] = token
    confirm(phone, (csrf, decision, op, action), "bound" if token else "unbound")
    new = request(c, api + "/push")[0]
    assert new["revision"] != status["revision"]
    assert new["token_sha256"] == (sha(token.encode()) if token else None)


def scan_db(env):
    cmd = ["pg_dump", "--no-owner", "--host=127.0.0.1",
           "--port", env["DATABASE_PORT"], "--no-password",
           "secrethub_test" + env["MIX_TEST_PARTITION"]]
    dump = subprocess.run(cmd, env=env, check=True, timeout=60,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert b"operator_push_endpoints" in dump.stdout
    scan_private(dump.stdout, "database-export")
    return dump.stdout


def check_recovery(env, snapshot, revoked, active):
    # Use only the disposable cluster created by database(). Compare its
    # actual data directory again before altering connection settings.
    live = "secrethub_test" + env["MIX_TEST_PARTITION"]
    assert re.fullmatch(r"secrethub_test_mtls_[0-9a-f]{12}", live)
    old = live + "_quarantine"

    def sql(db, query):
        cmd = ["psql", "-X", "-qAtw", "--set=ON_ERROR_STOP=1",
               "--host=127.0.0.1", "--port", env["DATABASE_PORT"], "--dbname", db]
        result = subprocess.run(
            cmd, input=query if isinstance(query, bytes) else query.encode(),
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=90,
        )
        scan_private(result.stdout, "restore-output")
        return result.stdout.strip()

    assert sql("postgres", "SHOW data_directory") == env["PG_TEST_DIR"].encode()
    sql("postgres", f"CREATE DATABASE {old}")
    # pg_dump 17 emits this preamble even for a PostgreSQL 16 source.
    # Remove just the unsupported SET on older servers, never a COPY row.
    if int(sql("postgres", "SHOW server_version_num")) < 170000:
        preamble, separator, rows = snapshot.partition(b"\nCOPY ")
        preamble = preamble.replace(b"\nSET transaction_timeout = 0;\n", b"\n", 1)
        snapshot = preamble + separator + rows
    sql(old, snapshot)
    count = "SELECT count(*) FROM operator_push_endpoints WHERE disabled_at IS NULL"
    assert sql(old, count) == b"1" and sql(live, count) == b"0"
    sql("postgres", f"ALTER DATABASE {old} ALLOW_CONNECTIONS false")
    assert sql("postgres", f"SELECT datallowconn FROM pg_database WHERE datname='{old}'") == b"f"
    # The listener has no fallback to the restored identity during or after
    # an outage of the live fixture. Never start a worker against the copy.
    sql("postgres", f"ALTER DATABASE {live} ALLOW_CONNECTIONS false")
    try:
        sql("postgres", f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{live}'")
        assert request(active, api + "/status", 503) == "core_unavailable"
    finally:
        sql("postgres", f"ALTER DATABASE {live} ALLOW_CONNECTIONS true")
    for _ in range(12):
        try:
            assert request(active, api + "/status")[0]["state"] == "unsealed"
            break
        except AssertionError:
            time.sleep(0.5)
    else:
        raise RuntimeError("fixture did not reconnect")
    assert request(revoked, api + "/bootstrap", 403) == "forbidden"
    assert sql(live, count) == b"0"
    print("PASS: isolated pre-revocation restore, database outage and live recovery", flush=True)


def access_decision(phone, row, action, result, role=None):
    conn, ka, reg = phone
    _, csrf = boot(phone, "active")
    assert action in row["allowed_actions"]
    opts = {"role_ref": role["id"], "role_revision": role["revision"]} if role else {}
    op = str(uuid.uuid4())
    payload = {
        "action": action,
        "client_operation_id": op,
        "target": {"kind": row["kind"], "id": row["id"]},
        "expected_revision": {"revision": row["revision"]},
        "options": opts,
    }
    challenge = request(conn, api + "/challenges", 200, "POST", payload, csrf)[0]
    h, p = challenge["protected_b64"], challenge["payload_b64"]
    assert json.loads(dec(h)) == {
        "alg": "ES256", "typ": "sh-operator-v1+jws", "kid": reg["key_id"],
    }
    claims = json.loads(dec(p))
    assert all(claims[k] == v for k, v in payload.items())
    assert claims["aud"] == origin + api and claims["device_id"] == reg["device_id"]
    assert claims["preview"] == {"record": row, "role": role}
    decision = {"challenge_id": challenge["challenge_id"], "compact_jws": sign(ka, h, p)}
    confirm(phone, (csrf, decision, op, action), result)


def confirm(phone, prepared, expected, state="applied"):
    csrf, decision, opid, action = prepared
    c = phone[0]
    receipt = request(c, api + "/decisions", 200, "POST", decision, csrf)[0]
    assert receipt == {
        "client_operation_id": opid,
        "action": action,
        "state": state,
        "result": expected,
    }, (receipt["state"], receipt["result"])
    assert request(c, api + "/operations/" + opid)[0] == receipt
    assert request(c, api + "/decisions", 200, "POST", decision, csrf)[0] == receipt
    return opid


def build_cli(directory):
    # CLI.Config expands HOME at compile time. Build a fresh copy so neither
    # cached beams nor a developer's ~/.secrethub can participate in the test.
    root = directory / "cli"
    app = root / "apps/secrethub_cli"
    app.mkdir(parents=True)
    for name in ("mix.exs", "mix.lock", "apps/secrethub_cli/mix.exs"):
        shutil.copyfile(repo / name, root / name)
    for name in ("config", "lib"):
        shutil.copytree(repo / "apps/secrethub_cli" / name, app / name)
    (root / "deps").symlink_to(repo / "deps", target_is_directory=True)
    env = {
        "HOME": str(root),
        "PATH": os.environ["PATH"],
        "ERL_FLAGS": "+S 2:2",
        "ERL_CRASH_DUMP": os.devnull,
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    build_env = dict(
        env,
        MIX_ENV="test",
        MIX_HOME=os.environ.get("MIX_HOME", str(Path.home() / ".mix")),
        HEX_HOME=os.environ.get("HEX_HOME", str(Path.home() / ".hex")),
        HEX_OFFLINE="1",
    )
    subprocess.run(
        ["mix", "escript.build"], cwd=app, env=build_env, timeout=240, check=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return app / "secrethub", root, env


def approve_cli(phone, code):
    c = phone[0]
    [pending] = request(c, api + "/requests?kind=cli")[0]["items"]
    assert pending == request(c, api + "/requests/cli/" + pending["id"])[0]
    assert ["Verification code", code] in pending["facts"]
    [role] = request(c, api + "/roles?kind=cli")[0]["items"]
    assert role == request(c, api + "/roles/cli/" + role["id"])[0]
    assert role["state"] == "enabled"
    access_decision(phone, pending, "cli.approve", "approved", role)
    return pending["id"]


def revoke_cli(phone, row_id):
    c = phone[0]
    [grant] = request(c, api + "/access?kind=cli")[0]["items"]
    assert grant["state"] == "claimed"
    assert grant == request(c, api + "/access/cli/" + row_id)[0]
    access_decision(phone, grant, "cli.revoke", "revoked")


def check_real_cli(cli, admin, core, phone):
    exe, home, env = cli
    assert admin("cli_server", port=machine_port)
    wait_for(machine_port, core)
    server = f"http://127.0.0.1:{machine_port}"
    config = home / ".secrethub/config.toml"
    config.parent.mkdir(mode=0o700)
    config.write_text(f'server_url = "{server}"')

    def command(args, status=0):
        result = subprocess.run(
            [exe, *args], cwd=home, env=env, timeout=25, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        # No raw client diagnostics, response bodies or credentials in failures.
        assert result.returncode == status, (args[0], result.returncode)
        return result.stdout

    with child([exe, "login", "--server", server], home, env) as (login, inbox):
        code = receive(inbox)
        assert admin("check_delivery")
        row_id = approve_cli(phone, code)
        assert login.wait(timeout=25) == 0
    assert admin("check_claim")
    print("PASS: CLI login, matching code, signed mTLS approval and one HTTP claim", flush=True)

    original = config.read_bytes()
    public = ["secret", "get", "lab.public", "--server", server, "--format", "json"]
    private = ["secret", "get", "lab.private", "--server", server, "--format", "json"]
    assert "fixture-public" in command(public)
    assert "403" in command(private, 1)
    listed = command(["secret", "list", "--format", "json"])
    assert "lab.public" in listed and "lab.private" not in listed
    time.sleep(1)  # The issued_at field has second resolution.
    assert "renewed" in command(["renew"])
    renewed = config.read_bytes()
    assert tomllib.loads(original.decode())["auth"]["token"] != tomllib.loads(
        renewed.decode()
    )["auth"]["token"]
    assert "fixture-public" in command(public)
    print("PASS: permitted read, denied sibling, filtered metadata and CLI renewal", flush=True)

    revoke_cli(phone, row_id)
    for credentials in (renewed, original):
        config.write_bytes(credentials)
        assert "401" in command(public, 1)
        assert "403" in command(["renew"], 1)
    config.unlink()
    print("PASS: revoked original and renewed CLI credentials cannot read or renew", flush=True)


def run(d, directory, env, cli):
    sroot = cert(d, "server-ca")
    client_root = cert(d, "operator-client-ca")
    foreign = cert(d, "foreign-ca")
    cert(d, "server", sroot, server=True)
    cert(d, "unrelated", foreign)
    cert(d, "unlisted", client_root)
    cert(d, "server-only", client_root, server=True)
    cert(d, "expired", client_root, expired=True)
    a = cert(d, "mobile-a", client_root)
    b = cert(d, "mobile-b", client_root)
    root_hash = sha(sroot[1].public_bytes(der))
    host_config = (repo / "infrastructure/caddy/Caddyfile.operator").read_text()
    host_config = host_config.replace(
        "https://operator.example.test {", origin + " {\n    bind 127.0.0.1"
    )
    assert host_config.count("reverse_proxy 127.0.0.1:4667") == 2
    host_config = host_config.replace("127.0.0.1:4667", f"127.0.0.1:{private}")
    for asset in ("server.crt", "server.key", "operator-client-ca.crt"):
        host_config = host_config.replace("/run/operator/" + asset, d[asset])
    config_file = memory_file(d["resources"], host_config.encode())
    registry = memory_file(
        d["resources"], encode({"environment_id": "lab", "devices": []})
    )
    proxy = secrets.token_hex(32)
    settings = {
        "ENABLED": "1",
        "ORIGIN": origin,
        "ENVIRONMENT_ID": "lab",
        "VAULT_REF": "vault-1",
        "NODE_REF": "core-1",
        "PROXY_TOKEN": proxy,
        "PORT": str(private),
        "DEVICES_FILE": registry,
        "PAIRING": "1",
        "VAULT": "1",
        "AUTHORIZATIONS": "1",
        "PUSH_ENABLED": "1",
        "APNS_ENVIRONMENT": "sandbox",
        "APNS_TEAM_ID": "TESTTEAM01",
        "APNS_KEY_ID": "TESTKEY001",
        "APNS_KEY_FILE": memory_file(
            d["resources"], keygen().private_bytes(
                pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        ),
        "SINGLE_CORE": "true",
        "CLIENT_CA": d["operator-client-ca.crt"],
        "ROOT_SHA256": root_hash,
        "SESSION_KEY": secrets.token_hex(32),
    }
    env = dict(
        env, **{"SECRET_HUB_OPERATOR_" + key: val for key, val in settings.items()}
    )
    proxy_env = {
        "PATH": env["PATH"],
        "HOME": str(directory),
        "XDG_DATA_HOME": str(directory / "data"),
        "XDG_CONFIG_HOME": str(directory / "config"),
        "SECRET_HUB_OPERATOR_PROXY_TOKEN": proxy,
    }
    opts = ["--config", config_file, "--adapter", "caddyfile"]
    adapted = subprocess.run(
        ["caddy", "adapt", *opts],
        env=proxy_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    servers = json.loads(adapted.stdout)["apps"]["http"]["servers"]
    assert [s["listen"] for s in servers.values()] == [[f"127.0.0.1:{port}"]]
    assert (
        re.findall(r'"dial"\s*:\s*"([^"]+)"', adapted.stdout.decode())
        == [f"127.0.0.1:{private}"] * 2
    )
    with child(["mix", "run", "--no-compile", "-e", driver], repo, env) as (
        core,
        inbox,
    ):
        assert receive(inbox) == "@READY"

        def admin(command, **payload):
            core.stdin.write(json.dumps(dict(payload, command=command)) + "\n")
            core.stdin.flush()
            reply = receive(inbox)
            assert reply.startswith("@REPLY ")
            result = json.loads(reply[len("@REPLY ") :])
            if "error" in result:
                raise RuntimeError((command, result["error"]))
            return result["ok"]

        print(
            "PASS: Core operator listener, PostgreSQL, sealed 3-of-5 Vault", flush=True
        )
        with child(["caddy", "run", *opts], directory, proxy_env) as (caddy, _):
            wait_for(port, caddy)
            path = api + "/bootstrap"
            mobile_a = enroll(d, admin, "mobile-a", a, root_hash)
            mobile_b = enroll(d, admin, "mobile-b", b, root_hash)
            print(
                "PASS: two invitations, separate Kt CSRs, Ka ES256 proofs and client leaf registration",
                flush=True,
            )
            fake = {
                "X-SH-Verified-Leaf": mobile_a[2]["leaf_sha256"],
                "X-SH-Operator-Proxy": "untrusted",
            }
            assert (
                request(
                    http.client.HTTPConnection("127.0.0.1", private, timeout=5),
                    path,
                    403,
                    headers=fake,
                )
                == "forbidden"
            )
            for name in [None, "unrelated", "server-only", "expired"]:
                try:
                    request(client(d, name), path)
                except (
                    ssl.SSLError,
                    ConnectionResetError,
                    http.client.RemoteDisconnected,
                ):
                    pass
                else:
                    raise AssertionError(("unexpected TLS acceptance", name))
            assert (
                request(client(d, "unlisted"), path, 403, headers=fake) == "forbidden"
            )
            c = mobile_a[0]
            for blocked in [
                "/admin",
                "/admin/operator-devices",
                "/v1/sys/unseal",
                "/vault/unseal",
                "/human/ui",
                "/agent/socket/websocket",
                "/live/websocket",
                "/v1/sys/seal-status",
                api + "/shares",
            ]:
                request(c, blocked, 404)
            request(c, path, 404, "POST")
            print(
                "PASS: mTLS, wrong CA/EKU, expired and unknown leaf, direct access, spoofed headers, site isolation",
                flush=True,
            )
            confirm(mobile_a, challenge(mobile_a), "activated")
            confirm(mobile_b, challenge(mobile_b), "activated")
            print(
                "PASS: signed activation, pending-device restrictions, CSRF checks, invalid signatures and idempotent receipts",
                flush=True,
            )
            assert request(c, api + "/requests?kind=cli", 423) == "vault_sealed"
            first = admin("mobile-a")
            last = admin("mobile-c")
            assert request(c, api + "/push", 423) == "vault_sealed"
            initial = request(c, api + "/status")[0]
            assert (
                initial["threshold"] == 3
                and initial["progress"] == 0
                and initial["total_shares"] == 5
            )
            op = confirm(mobile_a, challenge(mobile_a, first), "contributed")
            assert request(mobile_b[0], api + "/operations/" + op, 404) == "not_found"
            assert "contributed" not in initial and "certificate_expires_at" not in initial
            header = {"X-SecretHub-Status": "2"}
            ours = request(c, api + "/status", headers=header)[0]
            other = request(mobile_b[0], api + "/status", headers=header)[0]
            assert ours["progress"] == other["progress"] == 1
            assert ours["epoch"] == other["epoch"] == initial["epoch"]
            assert ours["contributed"] is True and other["contributed"] is False
            assert datetime.datetime.fromisoformat(ours["certificate_expires_at"]) == a[1].not_valid_after_utc
            print("PASS: opt-in status, leaf expiry and epoch membership through Caddy", flush=True)
            confirm(
                mobile_a, challenge(mobile_a, last), "already_contributed", "rejected"
            )
            confirm(
                mobile_b, challenge(mobile_b, first), "already_contributed", "rejected"
            )
            stale = challenge(mobile_b, last)
            assert admin("web")["progress"] == 2
            assert (
                request(
                    mobile_b[0], api + "/decisions", 409, "POST", stale[1], stale[0]
                )
                == "stale_revision"
            )
            assert request(c, api + "/status")[0]["progress"] == 2
            confirm(mobile_b, challenge(mobile_b, last), "unsealed")
            status = request(c, api + "/status")[0]
            assert (
                status["state"] == "unsealed"
                and not status["sealed"]
                and status["share_generation"] is None
            )
            assert request(mobile_b[0], api + "/requests?kind=cli", 403) == "forbidden"
            devices = request(c, api + "/devices")[0]["items"]
            assert {row["id"] for row in devices} == {
                mobile_a[2]["device_id"], mobile_b[2]["device_id"]
            }
            assert request(c, api + "/certificates")[0]["items"] == []
            events = request(c, api + "/audit")[0]["items"]
            assert any(row["title"] == "operator.activated" for row in events)
            for section in ("devices", "certificates", "audit"):
                assert request(mobile_b[0], api + "/" + section, 403) == "forbidden"
            print("PASS: scoped device, CA and audit views through Caddy", flush=True)
            assert request(mobile_b[0], api + "/push", 403) == "forbidden"
            assert request(c, api + "/status", headers=header)[0]["contributed"] is False

            lost = enroll(d, admin, "lost", cert(d, "lost", client_root), root_hash)
            confirm(lost, challenge(lost), "activated")
            row = request(c, api + "/devices/" + lost[2]["device_id"])[0]
            assert ["Client certificate", lost[2]["leaf_sha256"]] in row["facts"]
            access_decision(mobile_a, row, "device.revoke", "revoked")
            assert request(lost[0], api + "/status", 403) == "forbidden"
            print("PASS: signed peer removal, receipt retry and same-session denial", flush=True)
            # The complete scenario spans more than one device quota window.
            # Keep the production limits and start CLI login after this pause.
            time.sleep(61)
            for marker in push_markers:
                push_decision(mobile_a, marker)
            snapshot = scan_db(env)
            if cli:
                check_real_cli(cli, admin, core, mobile_a)
            else:
                pending = admin("cli")
                assert admin("check_delivery")
                assert approve_cli(mobile_a, pending["code"]) == pending["id"]
                assert admin("claim")
                revoke_cli(mobile_a, pending["id"])
                assert admin("revoked")
                print("PASS: mTLS CLI approval, one claim, renewal and revocation", flush=True)
            push_decision(mobile_a)
            print("PASS: signed bind, rotation, one captured reminder and signed unlink", flush=True)
            rows = admin("check")
            assert sum(row["result"] == "unsealed" for row in rows) == 1
            print(
                "PASS: 3-of-5 mobile/Web-domain/mobile, commitment binding, stale revisions, duplicate device/coordinate, audit and key validation",
                flush=True,
            )
            admin("revoke", id=mobile_a[2]["device_id"])
            assert request(c, path, 403) == "forbidden"
            assert request(c, api + "/operations/" + op, 403) == "forbidden"
            assert request(mobile_b[0], api + "/status")[0]["state"] == "unsealed"
            if args.recovery_check:
                check_recovery(env, snapshot, c, mobile_b[0])
            print(
                "PASS: immediate revocation on same TLS session with second phone unaffected",
                flush=True,
            )


if __name__ == "__main__":
    if not __debug__ or os.environ.get("MIX_ENV") != "test" or os.geteuid() == 0:
        raise SystemExit(
            "Run as a non-root user with MIX_ENV=test and Python assertions enabled"
        )
    if not hasattr(os, "memfd_create") or not Path("/proc/self/fd").exists():
        raise SystemExit("Linux with memfd and /proc is required")
    for exe in ("caddy", "initdb", "pg_ctl", "pg_dump", "mix"):
        if not shutil.which(exe):
            raise SystemExit("Missing executable: " + exe)
    if not all(
        ipaddress.ip_address(x[4][0]).is_loopback
        for x in socket.getaddrinfo("localhost", 0)
    ):
        raise SystemExit("localhost must resolve exclusively to loopback")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser()
    parser.add_argument("--real-cli", action="store_true", help="build and run the CLI escript")
    parser.add_argument("--recovery-check", action="store_true",
                        help="exercise the isolated pre-revocation restore and database outage")
    args = parser.parse_args()
    if args.recovery_check and not shutil.which("psql"):
        raise SystemExit("Missing executable: psql")
    private, port, pgport, machine_port = free_ports()
    origin = f"https://localhost:{port}"
    with (
        tempfile.TemporaryDirectory(prefix="operator-tls-") as td,
        contextlib.ExitStack() as resources,
    ):
        directory = Path(td).resolve()
        cli = build_cli(directory) if args.real_cli else None
        with database(directory, resources, pgport) as env:
            run({"resources": resources}, directory, env, cli)
    if privacy_failures:
        raise RuntimeError("synthetic push marker in " + ", ".join(sorted(privacy_failures)))
    print("PASS: no raw notification token marker in service logs, HTTP responses or database export")
