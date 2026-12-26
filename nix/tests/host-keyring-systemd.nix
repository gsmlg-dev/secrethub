# NixOS VM with the packaged Agent's local credential stack. Only the remote
# Connection is replaced so the driver can change Core decisions at runtime.
{ pkgs, agentModule, launcher, agentPackage, pythonBackend }:
let
  dbEntry = "11111111-2222-4333-8444-555555555555";
  tokenEntry = "22222222-2222-4333-8444-555555555555";

  vmAgent = pkgs.writeShellScriptBin "secrethub_agent" ''
    export ERL_FLAGS="+S 2:2"
    if [ "$1" = start ]; then
      exec ${agentPackage}/bin/secrethub_agent eval 'Code.require_file("${./host-keyring-runtime.exs}")'
    fi
    exec ${agentPackage}/bin/secrethub_agent "$@"
  '';

  python = pkgs.python3.withPackages (_: [ pythonBackend ]);
  userLookup = pkgs.writeScript "host-keyring-user-lookup" ''
    #!${python}/bin/python3
    import keyring
    from pathlib import Path

    expected = Path.home() / ".local/state/secrethub-agent/expected-user"
    assert keyring.get_password("vm", "bob") == expected.read_text()
  '';

  report = file: [
    "${pkgs.bash}/bin/sh"
    "-c"
    ''printf %s "''${DB_PASSWORD-}" > ${file}.value; id -u > ${file}.uid; ls "$CREDENTIALS_DIRECTORY" > ${file}.creds''
  ];

  # SIGHUP observes the running process again; it must not refresh either its
  # environment or systemd's activation-scoped credential copy.
  snapshotConsumer = pkgs.writeScript "host-keyring-snapshot-consumer" ''
    #!${pkgs.python3}/bin/python3
    import os, signal
    from pathlib import Path

    runtime = Path(os.environ["RUNTIME_DIRECTORY"])
    credential_dir = Path(os.environ["CREDENTIALS_DIRECTORY"])
    (runtime / "pid").write_text(str(os.getpid()))
    generation = 0

    def snapshot(*_args):
        global generation
        assert sorted(path.name for path in credential_dir.iterdir()) == ["db"]
        credential = credential_dir / "db"
        assert credential.stat().st_mode & 0o222 == 0
        (runtime / "environment").write_bytes(os.environb[b"DB_PASSWORD"])
        (runtime / "credential").write_bytes(credential.read_bytes())
        generation += 1
        (runtime / "generation.tmp").write_text(str(generation))
        (runtime / "generation.tmp").replace(runtime / "generation")

    signal.signal(signal.SIGHUP, snapshot)
    snapshot()
    while True:
        signal.pause()
  '';

  socketDenied = pkgs.writeScript "host-keyring-socket-denied" ''
    #!${pkgs.python3}/bin/python3
    import socket, sys

    for path in sys.argv[1:]:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1)
            try:
                client.connect(path)
            except PermissionError:
                pass
            else:
                raise AssertionError("private Agent socket accepted an unrelated UID")
  '';
in
pkgs.testers.runNixOSTest {
  name = "secrethub-host-keyring-systemd";

  nodes.machine = { pkgs, ... }: {
    imports = [ agentModule ];

    virtualisation.memorySize = 2048;
    systemd.services.secrethub-keyring-fixture = {
      before = [ "secrethub-agent.service" ];
      requiredBy = [ "secrethub-agent.service" ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; UMask = "0077"; };
      script = ''
        ${pkgs.openssh}/bin/ssh-keygen -q -t ecdsa -b 256 -N "" -f /run/hk-host-key
      '';
    };

    users.users.alice = { isSystemUser = true; group = "alice"; };
    # Interactive user with a lingering user manager for the per-user Agent.
    users.users.bob = { isNormalUser = true; linger = true; };
    users.groups.alice = { };
    users.groups.hk-fixture = { };
    systemd.services.secrethub-agent.serviceConfig.SupplementaryGroups = [ "hk-fixture" ];
    # A runtime mask in /run cannot override the unit installed in /etc.
    # Make the Agent's start job fail deterministically during the outage.
    systemd.services.secrethub-agent.unitConfig.AssertPathExists = "!/run/hk-control/offline";

    services.secrethub-agent = {
      enable = true;
      coreUrl = "https://core.example.test:4665";
      hostKeyPath = "/run/hk-host-key";
      package = vmAgent;
      cliPackage = launcher;
      userAgent.enable = true;
      credentialReadyTimeoutSec = 10;
      credentialProviders = {
        db.entryId = dbEntry;
        token = {
          entryId = tokenEntry;
          units = [ "svc-dynamic.service" ];
        };
      };
      serviceCredentials = {
        svc-alice = {
          credentials.db = "db";
          environment.DB_PASSWORD = "db";
          command = report "/tmp/alice";
        };
        svc-dynamic = {
          credentials.token = "token";
          # DynamicUser implies PrivateTmp; report through a preserved runtime directory.
          command = [
            "${pkgs.bash}/bin/sh"
            "-ec"
            ''cd /run/hk-dynamic; id -u > dynamic.uid; ls "$CREDENTIALS_DIRECTORY" > dynamic.creds; cat "$CREDENTIALS_DIRECTORY/token" > dynamic.value''
          ];
        };
        svc-unlisted = {
          credentials.token = "token";
          command = [ "${pkgs.coreutils}/bin/touch" "/tmp/unlisted-started" ];
        };
        svc-snapshot = {
          credentials.db = "db";
          environment.DB_PASSWORD = "db";
          command = [ "${snapshotConsumer}" ];
        };
        # A successful ExecStartPre= acquisition must not validate the main
        # process: systemd acquires the credential again for it.
        svc-prestart = {
          credentials.db = "db";
          environment.DB_PASSWORD = "db";
          command = [ "${pkgs.coreutils}/bin/touch" "/tmp/prestart-main-started" ];
        };
      };
    };

    systemd.services.svc-alice = {
      # Repeated intentional failures must exercise credential handling rather
      # than the unrelated systemd activation-rate limit.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = { Type = "oneshot"; User = "alice"; UMask = "0077"; };
    };
    systemd.services.svc-dynamic.serviceConfig = {
      Type = "oneshot";
      DynamicUser = true;
      RuntimeDirectory = "hk-dynamic";
      RuntimeDirectoryPreserve = true;
      UMask = "0077";
    };
    systemd.services.svc-unlisted.serviceConfig = { Type = "oneshot"; User = "alice"; };
    systemd.services.svc-snapshot.serviceConfig = {
      Type = "exec";
      User = "alice";
      RuntimeDirectory = "hk-snapshot";
      RuntimeDirectoryMode = "0700";
      UMask = "0077";
    };
    systemd.services.svc-prestart.serviceConfig = {
      Type = "oneshot";
      ExecStartPre = "${launcher}/bin/secrethub-exec --credential db -- ${pkgs.coreutils}/bin/true";
    };
  };

  testScript = ''
    import shlex
    import time

    def run_python(code):
        return machine.succeed("${pkgs.python3}/bin/python3 -c " + shlex.quote(code))

    def set_provider(name, fixture, limit=None):
        prefix = "ok " if limit is None else f"limit {limit} "
        run_python(
            f"from pathlib import Path; value = Path('/run/hk-control/expected-{fixture}').read_bytes(); "
            f"control = Path('/run/hk-control/{name}'); "
            f"control.write_bytes({prefix.encode()!r} + value.replace(b'\\n', b'\\\\n')); control.chmod(0o644)"
        )

    def assert_value(path, fixture):
        # The comparison stays inside the VM; neither values nor a mismatch
        # diff are returned to the test log.
        machine.succeed(f"cmp -s {shlex.quote(path)} /run/hk-control/expected-{fixture}")

    def assert_snapshot(fixture, generation):
        machine.wait_until_succeeds(f"test \"$(cat /run/hk-snapshot/generation)\" = {generation}")
        assert_value("/run/hk-snapshot/environment", fixture)
        assert_value("/run/hk-snapshot/credential", fixture)

    machine.wait_for_unit("secrethub-agent.service")
    machine.wait_until_succeeds("test -S /run/secrethub-credentials/db.sock", timeout=60)
    machine.succeed("install -d -m 2750 -g hk-fixture /run/hk-control")
    run_python(
        "from pathlib import Path; import secrets; canary = 'canary-' + secrets.token_hex(12); "
        "values = {'base': canary, 'multiline': canary + '\\nline-2', "
        "'initial': canary + '-initial', 'rotated': canary + '-rotated', 'token': secrets.token_hex(12)}; "
        "[(Path('/run/hk-control/expected-' + name).write_text(value), "
        "Path('/run/hk-control/expected-' + name).chmod(0o600)) for name, value in values.items()]"
    )

    with subtest("cold-start consumers wait for sockets and negotiated runtime"):
        machine.succeed("systemctl stop secrethub-agent.service")
        machine.fail("test -S /run/secrethub-agent/agent.sock")
        machine.fail("test -S /run/secrethub-credentials/db.sock")
        machine.succeed("printf unavailable > /run/hk-control/runtime")
        set_provider("db", "base")
        # Start the consumer while its dependencies are absent. Observe an
        # actual negative readiness probe before allowing negotiation to finish.
        machine.succeed("systemctl start --no-block svc-alice.service")
        machine.wait_until_succeeds("test -s /run/secrethub-agent/readiness.count")
        machine.succeed("test \"$(systemctl show -p ActiveState --value secrethub-credentials-ready.service)\" = activating")
        machine.fail("test -e /run/secrethub-agent/db.count")
        machine.fail("test -e /tmp/alice.value")
        machine.succeed("printf ready > /run/hk-control/runtime")
        machine.wait_until_succeeds("test -e /tmp/alice.value")
        machine.succeed("test \"$(systemctl show -p Result --value svc-alice.service)\" = success")
        assert_value("/tmp/alice.value", "base")
        machine.succeed("test \"$(stat -c %a /run/secrethub-credentials)\" = 700")

    with subtest("each service UID receives only its configured credential"):
        set_provider("db", "multiline")
        set_provider("token", "token")
        machine.succeed("systemctl start svc-alice.service svc-dynamic.service")
        assert_value("/tmp/alice.value", "multiline")
        assert_value("/run/hk-dynamic/dynamic.value", "token")
        assert machine.succeed("cat /tmp/alice.creds").split() == ["db"]
        assert machine.succeed("cat /run/hk-dynamic/dynamic.creds").split() == ["token"]
        alice = machine.succeed("id -u alice").strip()
        assert machine.succeed("cat /tmp/alice.uid").strip() == alice
        dynamic = machine.succeed("cat /run/hk-dynamic/dynamic.uid").strip()
        assert dynamic not in ("0", alice)
        machine.succeed("test \"$(stat -c %a /run/secrethub-agent/agent.sock)\" = 600")
        machine.succeed("test \"$(stat -c %a /run/secrethub-credentials/db.sock)\" = 600")
        machine.succeed("sudo -u alice ${socketDenied} /run/secrethub-agent/agent.sock /run/secrethub-credentials/db.sock")
        machine.succeed("sudo -u bob ${socketDenied} /run/secrethub-agent/agent.sock /run/secrethub-credentials/token.sock")

    with subtest("systemd unit restriction rejects an unlisted service before a Core lookup"):
        before = machine.succeed("cat /run/secrethub-agent/token.count")
        assert int(before) > 0
        machine.fail("systemctl start svc-unlisted.service")
        machine.fail("test -e /tmp/unlisted-started")
        assert machine.succeed("cat /run/secrethub-agent/token.count") == before
        machine.wait_until_succeeds("journalctl -u secrethub-agent.service | grep -qF 'Credential provider refused token: unit'", timeout=10)

    with subtest("running services keep their activation snapshot until restart"):
        set_provider("db", "initial")
        machine.succeed("systemctl start svc-snapshot.service")
        assert_snapshot("initial", 1)
        pid = machine.succeed("systemctl show -p MainPID --value svc-snapshot.service").strip()
        assert int(pid) > 0
        assert machine.succeed("cat /run/hk-snapshot/pid").strip() == pid
        machine.succeed(f"test \"$(stat -c %u /proc/{pid})\" = \"$(id -u alice)\"")
        machine.succeed("test \"$(stat -c '%U %a' /run/hk-snapshot)\" = 'alice 700'")
        machine.fail("sudo -u bob test -r /run/hk-snapshot/credential")
        before = machine.succeed("cat /run/secrethub-agent/db.count")

        set_provider("db", "rotated")
        machine.succeed("systemctl kill --kill-whom=main --signal=HUP svc-snapshot.service")
        assert_snapshot("initial", 2)
        assert machine.succeed("systemctl show -p MainPID --value svc-snapshot.service").strip() == pid
        assert machine.succeed("cat /run/secrethub-agent/db.count") == before

        machine.succeed("systemctl restart svc-snapshot.service")
        assert_snapshot("rotated", 1)
        assert machine.succeed("systemctl show -p MainPID --value svc-snapshot.service").strip() != pid
        machine.succeed("systemctl stop svc-snapshot.service")
        machine.fail("test -e /run/hk-snapshot")

    with subtest("credential values never appear in generated units or service journals"):
        machine.fail("systemctl cat svc-alice.service svc-dynamic.service svc-snapshot.service secrethub-agent.service | grep -qF -f /run/hk-control/expected-base")
        machine.fail("grep -rqF -f /run/hk-control/expected-base /etc/systemd")
        wal = "/var/lib/secrethub-agent/access-audit/observations.wal"
        machine.succeed(f"grep -aqF 'release_intent' {wal}")
        machine.fail(f"grep -aqF -f /run/hk-control/expected-base {wal}")
        machine.fail("journalctl -u svc-alice.service -u svc-dynamic.service -u svc-snapshot.service -u secrethub-agent.service | grep -qF -f /run/hk-control/expected-base")

    with subtest("denial or outage prevents the next activation"):
        machine.succeed("rm -f /tmp/alice.*; printf deny > /run/hk-control/db")
        machine.fail("systemctl start svc-alice.service")
        machine.fail("test -e /tmp/alice.value")
        machine.succeed("touch /run/hk-control/offline; systemctl stop secrethub-agent.service")
        machine.fail("systemctl start secrethub-agent.service")
        set_provider("db", "base")
        machine.fail("systemctl start svc-alice.service")
        machine.fail("systemctl is-active secrethub-agent.service")
        machine.fail("test -S /run/secrethub-credentials/db.sock")
        machine.fail("test -e /tmp/alice.value")
        machine.succeed("rm /run/hk-control/offline")
        machine.succeed("systemctl start svc-alice.service")
        assert_value("/tmp/alice.value", "base")

    with subtest("readiness is rechecked on activation and times out before credential acquisition"):
        machine.succeed("rm -f /tmp/alice.*; printf unavailable > /run/hk-control/runtime")
        before = machine.succeed("cat /run/secrethub-agent/db.count")
        started = time.monotonic()
        machine.fail("systemctl start svc-alice.service", timeout=20)
        assert time.monotonic() - started < 20
        assert machine.succeed("cat /run/secrethub-agent/db.count") == before
        machine.fail("test -e /tmp/alice.value")
        machine.wait_until_succeeds("journalctl -u secrethub-credentials-ready.service | grep -qF 'readiness timed out'", timeout=10)
        machine.succeed("printf ready > /run/hk-control/runtime")
        machine.succeed("systemctl start svc-alice.service")
        machine.succeed("test -e /tmp/alice.value")

    with subtest("pre-start success followed by main-process denial cannot start the target"):
        set_provider("db", "base", limit=1)
        machine.fail("systemctl start svc-prestart.service")
        machine.fail("test -e /tmp/prestart-main-started")
        assert int(machine.succeed("cat /run/secrethub-agent/db.count")) >= 2

    with subtest("the per-user Agent runs with its own key, state and private socket"):
        uid = machine.succeed("id -u bob").strip()
        sock = f"/run/user/{uid}/secrethub/agent.sock"
        machine.wait_until_succeeds(f"test -S {sock}", timeout=120)
        machine.succeed(f"test \"$(stat -c '%U %a' /run/user/{uid}/secrethub)\" = 'bob 700'")
        key = "/home/bob/.local/state/secrethub-agent/user-host-key"
        machine.succeed(f"test \"$(stat -c '%U %a' {key})\" = 'bob 600'")
        machine.succeed(f"grep -q 'BEGIN OPENSSH PRIVATE KEY' {key}")
        state = "/home/bob/.local/state/secrethub-agent"
        machine.succeed(f"test \"$(stat -c '%U %a' {state}/client-auth)\" = 'bob 700'")
        machine.succeed(f"test \"$(stat -c '%U %a' {sock})\" = 'bob 600'")
        machine.succeed(f"test -s {state}/expected-user")
        machine.succeed(f"sudo -u alice ${socketDenied} {sock}")
        # Login sessions export the socket path; pam_systemd provides XDG_RUNTIME_DIR.
        machine.succeed("grep -F 'SECRET_HUB_AGENT_SOCKET_PATH=\"$XDG_RUNTIME_DIR/secrethub/agent.sock\"' /etc/set-environment")
        session = machine.succeed(f"su - bob -c 'XDG_RUNTIME_DIR=/run/user/{uid}; . /etc/set-environment; echo $SECRET_HUB_AGENT_SOCKET_PATH'").strip()
        assert session == sock, session
        machine.succeed("su - bob -c 'command -v secrethub-exec'")
        machine.succeed(f"su - bob -c 'export XDG_RUNTIME_DIR=/run/user/{uid}; . /etc/set-environment; PYTHON_KEYRING_BACKEND=keyrings.secrethub.SecretHubKeyring ${userLookup}'")
        wal = f"{state}/access-audit/observations.wal"
        machine.succeed(f"grep -aqF 'release_intent' {wal}")
        machine.fail(f"grep -aqF -f {state}/expected-user {wal}")
        # The system Agent and its private socket directory are unaffected.
        machine.succeed("systemctl is-active secrethub-agent.service")
        machine.succeed("test \"$(stat -c %a /run/secrethub-agent)\" = 700")

    with subtest("raw empty EOF fails in the main launcher"):
        machine.succeed("rm -f /tmp/alice.*; printf deny > /run/hk-control/db")
        machine.fail("systemctl start svc-alice.service")
        machine.fail("test -e /tmp/alice.value")
        machine.wait_until_succeeds("journalctl -u svc-alice.service | grep -qF 'secrethub-exec: credential db is empty'", timeout=10)
  '';
}
