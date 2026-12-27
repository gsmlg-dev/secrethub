# Import into the live Core/Agent VM, then run check-host-consumers as root
# after enrollment and the host-credentials.** grants are ready. No consumer
# is mocked: Git and Docker invoke the installed helpers through PATH.
{ pythonBackend }:
{ pkgs, config, ... }:
let
  python = pkgs.python3.withPackages (_: [ pythonBackend ]);
  registry = "127.0.0.1:${toString config.services.dockerRegistry.port}";
  registryAuth = "/run/host-keyring-registry";

  makeRegistryAuth = pkgs.writeScript "host-keyring-registry-auth" ''
    #!${python}/bin/python3
    import json, os, secrets, subprocess
    from pathlib import Path

    os.umask(0o077)
    root = Path("${registryAuth}")
    username = "vm-" + secrets.token_hex(8)
    password = secrets.token_urlsafe(32)
    result = subprocess.run(
        ["${pkgs.apacheHttpd}/bin/htpasswd", "-niB", username],
        input=(password + "\n").encode(), capture_output=True, check=False,
        timeout=30,
    )
    if result.returncode:
        raise SystemExit("registry fixture: htpasswd generation failed")
    (root / "htpasswd").write_bytes(result.stdout)
    (root / "credentials.json").write_text(json.dumps({"username": username, "password": password}))
  '';

  checkConsumers = pkgs.writeScriptBin "check-host-consumers" ''
    #!${python}/bin/python3
    import base64
    import functools
    import http.server
    import io
    import json
    import os
    import secrets
    import shutil
    import signal
    import subprocess
    import sys
    import tarfile
    import tempfile
    import threading
    import time
    import urllib.error
    import urllib.request
    import uuid
    from pathlib import Path
    from textwrap import dedent

    class CheckFailed(Exception):
        pass

    def require(condition, message):
        if not condition:
            raise CheckFailed(message)

    def run(label, argv, *, data=b"", env=None, cwd=None, status=0, timeout=60):
        try:
            result = subprocess.run(argv, input=data, capture_output=True,
                                    env=env, cwd=cwd, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            raise CheckFailed(label + ": timed out") from None
        if status is not None:
            require(result.returncode == status,
                    label + ": unexpected exit status " + str(result.returncode))
        # Neither commands containing credentials on stdin nor their captured
        # stdout/stderr are printed, including on failure.
        return result

    def await_condition(label, check, timeout=30):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.05)
        raise CheckFailed(label + ": timed out")

    def credential_args(action, service, account):
        return ["secrethub", "credential", action, "--namespace", "generic",
                "--service", service, "--account", account]

    def check_git(root, env):
        work = root / "git"
        work.mkdir()
        source = work / "source"
        exported = work / "exported"
        exported.mkdir()
        git = lambda args, **kw: run("Git " + args[0], ["git"] + args, env=env, cwd=work, **kw)
        git(["config", "--global", "credential.helper", "secrethub"])
        git(["config", "--global", "credential.useHttpPath", "true"])
        git(["init", "--initial-branch=main", str(source)])
        (source / "README").write_text("local host-keyring fixture\n")
        git(["-C", str(source), "add", "README"])
        git(["-C", str(source), "-c", "user.name=VM fixture", "-c",
             "user.email=fixture@example.invalid", "commit", "-m", "fixture"])
        git(["clone", "--bare", str(source), str(exported / "repo.git")])
        git(["--git-dir=" + str(exported / "repo.git"), "update-server-info"])

        class AuthenticatedGit(http.server.SimpleHTTPRequestHandler):
            def authenticated(self):
                if self.headers.get("Authorization") != self.server.authorization:
                    self.server.challenges += 1
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="host-keyring-vm"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return False
                self.server.authenticated += 1
                return True

            def do_GET(self):
                if self.authenticated():
                    super().do_GET()

            def do_HEAD(self):
                if self.authenticated():
                    super().do_HEAD()

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(AuthenticatedGit, directory=str(exported)))
        username = "git-" + secrets.token_hex(8)
        first, second, rejected = [secrets.token_urlsafe(24) for _ in range(3)]
        authorization = lambda password: "Basic " + base64.b64encode((username + ":" + password).encode()).decode()
        server.authorization = authorization(first)
        server.challenges = server.authenticated = 0
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        authority = "127.0.0.1:" + str(server.server_port)
        url = "http://" + authority + "/repo.git"

        def attrs(password=None, host=authority, path="repo.git"):
            fields = ["protocol=http", "host=" + host, "path=" + path]
            if password is not None:
                fields += ["username=" + username, "password=" + password]
            return ("\n".join(fields) + "\n\n").encode()

        def filled(password):
            result = git(["credential", "fill"], data=attrs())
            fields = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
            require(fields.get("username") == username and fields.get("password") == password,
                    "Git fill returned the wrong credential")

        try:
            require(git(["ls-remote", url], status=None).returncode != 0,
                    "Git authenticated endpoint unexpectedly accepted a missing credential")
            git(["credential", "approve"], data=attrs(first))
            filled(first)
            git(["clone", url, str(work / "clone")])
            require((work / "clone" / "README").read_bytes() == (source / "README").read_bytes(),
                    "Git authenticated clone contents differ")
            require(server.challenges > 0 and server.authenticated > 0,
                    "Git did not complete the HTTP authentication challenge")
            for request in (attrs(path="other.git"), attrs(host="127.0.0.1:1")):
                result = run("Git scoped miss", ["git-credential-secrethub", "get"], data=request, env=env)
                require(result.stdout == b"", "Git path or port isolation failed")

            git(["credential", "approve"], data=attrs(second))
            git(["credential", "reject"], data=attrs(first))
            filled(second)
            server.authorization = authorization(second)
            git(["ls-remote", url])

            # An HTTP rejection must erase the value Git just tried.
            server.authorization = authorization(rejected)
            require(git(["ls-remote", url], status=None).returncode != 0,
                    "Git accepted a rejected password")
            result = run("Git rejected credential miss", ["git-credential-secrethub", "get"],
                         data=attrs(), env=env)
            require(result.stdout == b"", "Git retained the rejected credential")
            git(["credential", "approve"], data=attrs(rejected))
            git(["ls-remote", url])
            git(["credential", "reject"], data=attrs(rejected))
            require(git(["credential", "fill"], data=attrs(), status=None).returncode != 0,
                    "Git fill succeeded after erase")
        finally:
            run("Git cleanup", ["git-credential-secrethub", "erase"],
                data=attrs(), env=env, status=None)
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        print("PASS Git: authenticated clone, scope, rotation and rejection", flush=True)

    def check_docker(root, env):
        run("Docker services", ["systemctl", "start", "docker.service", "docker-registry.service"], timeout=120)
        credential_file = Path("${registryAuth}/credentials.json")
        require(credential_file.stat().st_uid == 0 and credential_file.stat().st_mode & 0o777 == 0o600,
                "registry fixture credentials are not private to root")
        require(credential_file.parent.stat().st_mode & 0o777 == 0o700,
                "registry fixture directory is not private")
        credentials = json.loads(credential_file.read_text())
        username, password = credentials["username"], credentials["password"]
        registry = "${registry}"
        endpoint = "http://" + registry + "/v2/"
        # Do not use inherited proxy configuration, even for the readiness probe.
        http = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def requires_authentication():
            try:
                with http.open(endpoint, timeout=2):
                    raise CheckFailed("registry accepted an unauthenticated request")
            except urllib.error.HTTPError as error:
                require(error.code == 401, "registry returned an unexpected HTTP status")
                return True
            except urllib.error.URLError:
                return False

        await_condition("authenticated registry startup", requires_authentication)
        work = root / "docker"
        work.mkdir()
        config = work / "config.json"
        config.write_text(json.dumps({"credsStore": "secrethub"}))
        docker_env = dict(env, DOCKER_CONFIG=str(work), DOCKER_HOST="unix:///run/docker.sock",
                          DOCKER_CLI_HINTS="false")
        docker = lambda args, **kw: run("Docker " + args[0], ["docker"] + args,
                                       env=docker_env, cwd=work, timeout=120, **kw)
        helper = lambda operation, data=b"", **kw: run("Docker helper " + operation,
                     ["docker-credential-secrethub", operation], data=data, env=docker_env, **kw)
        image = registry + "/host-keyring/fixture:" + secrets.token_hex(8)

        try:
            docker(["login", registry, "--username", username, "--password-stdin"], data=password.encode())
            stored = json.loads(helper("get", registry.encode()).stdout)
            require(stored["Username"] == username and stored["Secret"] == password,
                    "Docker login did not store the expected credential")
            listing = json.loads(helper("list").stdout)
            require(listing.get(registry) == username, "Docker credential list omitted the login")
            saved = config.read_bytes()
            require(password.encode() not in saved and
                    base64.b64encode((username + ":" + password).encode()) not in saved,
                    "Docker stored credential material in config.json")
            require(all(not entry.get("auth") and not entry.get("identitytoken") and not entry.get("registrytoken")
                        for entry in json.loads(saved).get("auths", {}).values()),
                    "Docker config contains an inline credential")

            # Construct a tiny image locally; no base image or runtime download.
            rootfs = work / "rootfs.tar"
            with tarfile.open(rootfs, "w") as archive:
                payload = b"local host-keyring image fixture\n"
                member = tarfile.TarInfo("fixture")
                member.size, member.mode, member.mtime = len(payload), 0o644, 0
                archive.addfile(member, io.BytesIO(payload))
            docker(["import", str(rootfs), image])
            image_id = docker(["image", "inspect", "--format", "{{.Id}}", image]).stdout.strip()
            docker(["push", image])
            docker(["image", "rm", image])
            require(docker(["image", "inspect", image], status=None).returncode != 0,
                    "Docker image was still local before the authenticated pull")
            docker(["pull", image])
            require(docker(["image", "inspect", "--format", "{{.Id}}", image]).stdout.strip() == image_id,
                    "Docker pulled a different image")
            docker(["image", "rm", image])
            docker(["logout", registry])
            result = helper("get", registry.encode(), status=1)
            require(result.stdout == b"credentials not found in native keychain\n",
                    "Docker helper did not report the documented miss after logout")
            require(registry not in json.loads(helper("list").stdout),
                    "Docker logout left the credential listed")
            require(requires_authentication(), "registry was unavailable before the logged-out pull")
            require(docker(["pull", image], status=None).returncode != 0,
                    "Docker pull succeeded after logout")
            require(docker(["image", "inspect", image], status=None).returncode != 0,
                    "Docker left an image after the unauthenticated pull")
        finally:
            docker(["image", "rm", "--force", image], status=None)
            helper("erase", registry.encode(), status=None)
        print("PASS Docker: login, local push, authenticated pull and logout", flush=True)

    def check_python(env):
        import keyring
        from keyring.errors import PasswordDeleteError
        from keyrings.secrethub import SecretHubKeyring

        require(isinstance(keyring.get_keyring(), SecretHubKeyring),
                "Python keyring did not select the explicit SecretHub backend")
        service = "vm-python-" + secrets.token_hex(8)
        account = "application"
        value = secrets.token_urlsafe(24) + " é 密钥\nsecond line"
        updated = secrets.token_urlsafe(24) + " rotated"
        try:
            require(keyring.get_password(service, account) is None, "Python initial lookup was not a miss")
            keyring.set_password(service, account, value)
            require(keyring.get_password(service, account) == value, "Python Unicode value did not round-trip")
            credential = keyring.get_credential(service, None)
            require(credential is not None and credential.username == account and credential.password == value,
                    "Python username-free lookup did not resolve the single account")
            result = run("Python to CLI lookup", credential_args("get", service, account) + ["--field", "value"], env=env)
            require(result.stdout == value.encode(), "Python and CLI selected different values")
            keyring.set_password(service, "empty", "")
            require(keyring.get_password(service, "empty") == "", "Python empty value was treated as missing")
            require(keyring.get_credential(service, None) is None, "Python ambiguous lookup selected an account")
            keyring.set_password(service, account, updated)
            require(keyring.get_password(service, account) == updated, "Python read retained the prior value")
            keyring.delete_password(service, account)
            require(keyring.get_password(service, account) is None, "Python delete retained the value")
            try:
                keyring.delete_password(service, account)
            except PasswordDeleteError:
                pass
            else:
                raise CheckFailed("Python delete of an absent credential did not fail")
        finally:
            for name in (account, "empty"):
                run("Python cleanup", credential_args("delete", service, name), env=env, status=None)
        print("PASS Python keyring: explicit backend, Unicode, empty, ambiguity and CRUD", flush=True)

    def check_exec(root, env):
        work = root / "exec"
        work.mkdir()
        service = "vm-exec-" + secrets.token_hex(8)
        account = "application"
        value = secrets.token_urlsafe(24) + " spaces é\nsecond line"
        entry = json.loads(run("exec credential put", credential_args("put", service, account),
                               data=value.encode(), env=env).stdout)["entry_id"]
        mapping = work / "map.json"
        mapping.write_text(json.dumps({"env": {
            "HK_VALUE": {"entry_id": entry, "field": "value"},
            "HK_USERNAME": {"entry_id": entry, "field": "username"},
        }}))
        (work / "expected.json").write_text(json.dumps({"value": value, "username": account}))
        target = work / "target.py"
        target.write_text(dedent("""
            import json, os, signal, sys
            from pathlib import Path
            Path("started").touch()
            expected = json.loads(Path("expected.json").read_text())
            assert os.environ["HK_VALUE"] == expected["value"]
            assert os.environ["HK_USERNAME"] == expected["username"]
            Path("target.json").write_text(json.dumps({"pid": os.getpid(), "cwd": os.getcwd(), "args": sys.argv[1:]}))
            if sys.argv[1:] == ["signals"]:
                signal.signal(signal.SIGHUP, lambda *_: Path("hup").touch())
                Path("ready").touch()
                while True:
                    signal.pause()
            sys.stdout.buffer.write(sys.stdin.buffer.read())
            sys.stderr.buffer.write(b"fixture-stderr\\n")
            raise SystemExit(7)
        """))
        command = ["secrethub", "exec", "--map", str(mapping), "--", "${python}/bin/python3", str(target)]
        stdin = b"fixture stdin; preserved exactly\n"
        arguments = ["arg with spaces", "literal;$", ""]

        def execute(argv, environment):
            process = subprocess.Popen(argv, env=environment, cwd=work, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                stdout, stderr = process.communicate(stdin, timeout=60)
                require(process.returncode == 7, "exec did not preserve the target exit status")
                require(stdout == stdin and stderr == b"fixture-stderr\n", "exec changed target stdio")
                observation = json.loads((work / "target.json").read_text())
                require(observation == {"pid": process.pid, "cwd": str(work), "args": arguments},
                        "exec did not preserve PID, cwd or argv")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

        try:
            execute(command + arguments, env)
            (work / "target.json").unlink()
            (work / "started").unlink()
            collision = dict(env, HK_VALUE="already-present")
            result = run("exec collision", command + arguments, env=collision, cwd=work, status=1)
            require(result.stdout == b"" and not (work / "started").exists(),
                    "exec started the target despite an environment collision")
            execute(command[:2] + ["--replace-env"] + command[2:] + arguments, collision)

            process = subprocess.Popen(command + ["signals"], env=env, cwd=work,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                def target_ready():
                    require(process.poll() is None, "exec signal target exited before readiness")
                    return (work / "ready").exists()

                await_condition("exec target readiness", target_ready)
                require(json.loads((work / "target.json").read_text())["pid"] == process.pid,
                        "exec signal target is not the launcher's PID")
                process.send_signal(signal.SIGHUP)
                await_condition("exec SIGHUP delivery", lambda: (work / "hup").exists())
                process.send_signal(signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=10)
                require(process.returncode == -signal.SIGTERM and not stdout and not stderr,
                        "exec did not preserve signal termination")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

            (work / "target.json").unlink()
            (work / "started").unlink()
            mapping.write_text(json.dumps({"env": {"HK_VALUE": {"entry_id": str(uuid.uuid4()), "field": "value"}}}))
            result = run("exec missing binding", command + arguments, env=env, cwd=work, status=1)
            require(result.stdout == b"" and not (work / "started").exists(),
                    "exec started the target without all required credentials")
        finally:
            run("exec cleanup", credential_args("delete", service, account), env=env, status=None)
        print("PASS exec: exact values, stdio, PID, argv, collision, signals and fail-closed startup", flush=True)

    def main():
        require(os.geteuid() == 0, "run this VM check as root")
        os.umask(0o077)
        for executable in ("git", "docker", "secrethub", "secrethub-exec",
                           "git-credential-secrethub", "docker-credential-secrethub"):
            require(shutil.which(executable) is not None, "missing installed executable: " + executable)
        require(Path("/run/secrethub-agent/agent.sock").is_socket(), "the system Agent socket is absent")
        with tempfile.TemporaryDirectory(prefix="host-keyring-consumers-", dir="/run") as directory:
            root = Path(directory)
            home = root / "home"
            home.mkdir()
            env = {
                "PATH": os.environ["PATH"], "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "ERL_FLAGS": "+S 2:2",
                "SECRET_HUB_AGENT_SOCKET_PATH": "/run/secrethub-agent/agent.sock",
                "PYTHON_KEYRING_BACKEND": "keyrings.secrethub.SecretHubKeyring",
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "${pkgs.coreutils}/bin/false", "SSH_ASKPASS": "${pkgs.coreutils}/bin/false",
            }
            os.environ.update(env)
            run("Agent collection access", ["secrethub", "credential", "list", "--namespace", "generic"], env=env)
            check_git(root, env)
            check_docker(root, env)
            check_python(env)
            check_exec(root, env)

    if __name__ == "__main__":
        try:
            main()
        except CheckFailed as error:
            print("check-host-consumers: " + str(error), file=sys.stderr)
            raise SystemExit(1)
        except Exception as error:
            # Do not render exceptions with request bodies or captured output.
            print("check-host-consumers: unexpected " + type(error).__name__, file=sys.stderr)
            raise SystemExit(1)
  '';
in
{
  services.secrethub-agent.installCli = true;
  virtualisation.docker = {
    enable = true;
    daemon.settings."insecure-registries" = [ registry ];
  };
  services.dockerRegistry = {
    enable = true;
    listenAddress = "127.0.0.1";
    port = 5000;
    extraConfig = {
      auth.htpasswd.realm = "host-keyring-vm";
      log.level = "error";
      log.accesslog.disabled = true;
    };
  };
  systemd.services.host-keyring-registry-auth = {
    before = [ "docker-registry.service" ];
    requiredBy = [ "docker-registry.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      RuntimeDirectory = "host-keyring-registry";
      RuntimeDirectoryMode = "0700";
      UMask = "0077";
      ExecStart = "${makeRegistryAuth}";
    };
  };
  systemd.services.docker-registry = {
    # The non-root registry receives only the bcrypt file; the plaintext
    # fixture password stays in root's private runtime directory.
    environment = {
      REGISTRY_AUTH_HTPASSWD_PATH = "%d/htpasswd";
      OTEL_TRACES_EXPORTER = "none";
    };
    serviceConfig.LoadCredential = [ "htpasswd:${registryAuth}/htpasswd" ];
  };
  environment.systemPackages = [ pkgs.git python checkConsumers ];
}
