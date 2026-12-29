# Two disposable systems. The only cross-machine provisioning data are
# the public CA, SSH host fingerprint and the Core-issued binding ID.
{ pkgs, agentModule, corePackage, agentPackage, cliPackage, pythonBackend }:
let
  coreBin = "${corePackage}/bin/secrethub_core";
  testCore = ./host-keyring-core.exs;
  operator = ./host-keyring-operator.exs;
  fixtures = ''Code.require_file("${operator}"); Code.require_file("${testCore}")'';
  upgrade = ''${fixtures}; Code.require_file("${./host-keyring-upgrade.exs}")'';
  vmOperator = pkgs.writeScriptBin "vm-operator" ''
    #!${pkgs.python3}/bin/python3
    import json, socket, sys

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(45)
        client.connect("/run/secrethub/operator.sock")
        client.sendall(sys.argv[1].encode() + b"\n")
        reply = json.loads(client.makefile("rb").readline(16384))
        print(json.dumps(reply))
  '';

  # Keep only the activation digest. Compare both systemd's read-only copy
  # and the environment in the service, without sending bytes to the driver.
  consumer = pkgs.writeScript "keyring-live-consumer" ''
    #!${pkgs.python3}/bin/python3
    import hashlib, os, signal
    from pathlib import Path

    state = Path(os.environ["RUNTIME_DIRECTORY"])
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "db"

    def record(name):
        value = credential.read_bytes()
        assert value and value == os.environb[b"DB_PASSWORD"]
        (state / name).write_text(hashlib.sha256(value).hexdigest())

    signal.signal(signal.SIGHUP, lambda *_: record("after-hup"))
    record("initial")
    while True:
        signal.pause()
  '';
in
pkgs.testers.runNixOSTest {
  name = "secrethub-host-keyring-live";
  nodes.core = { pkgs, ... }: {
    virtualisation.memorySize = 2560;
    virtualisation.cores = 2;
    networking.firewall.allowedTCPPorts = [ 4665 ];
    environment.systemPackages = [ vmOperator ];
    users.groups.secrethub = { };
    users.users.secrethub = { isSystemUser = true; group = "secrethub"; };
    services.postgresql = {
      enable = true;
      package = pkgs.postgresql_16;
      ensureDatabases = [ "secrethub" ];
      ensureUsers = [ { name = "secrethub"; ensureDBOwnership = true; } ];
    };
    # Keep historical state separate from the clean install. The application
    # role owns both databases but has no permission to create databases.
    systemd.services.secrethub-upgrade-db = {
      after = [ "postgresql.service" "postgresql-setup.service" ];
      requires = [ "postgresql.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "postgres";
        ExecStart = "${pkgs.postgresql_16}/bin/createdb --owner=secrethub secrethub_upgrade";
      };
    };
    # Debris from previous runs must never be used for this qualification.
    # /run is guest tmpfs. Preserve the CA, shares and signing key across
    # process restarts only, outside the Nix store and the driver.
    systemd.tmpfiles.rules = [ "d /run/keyring-core 0700 secrethub secrethub -" ];
    systemd.services.secrethub = {
      wantedBy = [ "multi-user.target" ];
      after = [ "postgresql.service" "secrethub-upgrade-db.service" ];
      requires = [ "postgresql.service" "secrethub-upgrade-db.service" ];
      serviceConfig = {
        Type = "exec";
        User = "secrethub";
        RuntimeDirectory = "secrethub";
        RuntimeDirectoryMode = "0700";
        WorkingDirectory = "/run/keyring-core";
        UMask = "0077";
        LimitCORE = 0;
        TimeoutStopSec = 60;
      };
      environment = {
        LANG = "C.UTF-8";
        ERL_FLAGS = "+S 2:2";
        RELEASE_DISTRIBUTION = "none";
        RELEASE_TMP = "/run/secrethub";
        SECRETHUB_ROLE = "core";
        DATABASE_URL = "postgresql://secrethub@localhost/secrethub?socket_dir=/run/postgresql";
        SECRET_HUB_CLUSTER_NODE_ID = "keyring-core";
        SECRET_HUB_MANAGEMENT_ORIGIN = "https://management.example.test";
        SECRET_HUB_ACME_ENABLED = "false";
        SECRET_KEY_BASE_FILE = "/run/keyring-core/base";
        AUDIT_HMAC_KEY_FILE = "/run/keyring-core/hmac";
        AUDIT_HMAC_KEY_ID = "keyring-vm";
        SECRET_HUB_AGENT_ENDPOINT_HOST = "core";
        SECRET_HUB_AGENT_ENDPOINT_CERT_PATH = "/run/keyring-core/server.pem";
        SECRET_HUB_AGENT_ENDPOINT_KEY_PATH = "/run/keyring-core/server-key.pem";
        SECRET_HUB_AGENT_ENDPOINT_CA_CERT_PATH = "/run/keyring-core/ca.pem";
      };
      script = ''
        export RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)"
        if [ ! -f ca.pem ]; then
          head -c 64 /dev/urandom | base64 -w0 > base
          head -c 32 /dev/urandom | base64 -w0 > hmac
          (
            export DATABASE_URL='postgresql://secrethub@localhost/secrethub_upgrade?socket_dir=/run/postgresql'
            ${coreBin} eval '${upgrade}; SecretHub.Test.KeyringUpgrade.prepare()'
            if ${coreBin} eval 'SecretHub.Core.Release.preflight()' > legacy-preflight.json; then
              echo "preflight accepted the old schema" >&2
              exit 1
            fi
            ${pkgs.gnugrep}/bin/grep -q '"database_schema":false' legacy-preflight.json
            ${coreBin} eval '[{:ok, [_ | _], _}] = SecretHub.Core.Release.migrate()'
            ${coreBin} eval '[{:ok, [], _}] = SecretHub.Core.Release.migrate(); SecretHub.Core.Release.preflight()'
            ${coreBin} eval '${upgrade}; SecretHub.Test.KeyringUpgrade.verify()'
            touch upgrade-verified
          )
          ${coreBin} eval '[{:ok, [_ | _], _}] = SecretHub.Core.Release.migrate()'
          ${coreBin} eval '[{:ok, [], _}] = SecretHub.Core.Release.migrate()'
          ${coreBin} eval '${fixtures}; SecretHub.Test.KeyringCore.provision()'
        fi
        export SECRET_HUB_AGENT_ENDPOINT_SERVER=true
        ${coreBin} eval 'SecretHub.Core.Release.preflight()'
        # Boot the full, unmodified release. Add the private operator loop
        # after startup, without enabling distributed Erlang or a web admin.
        export RELEASE_BOOT_SCRIPT_CLEAN=start
        exec ${coreBin} eval '${fixtures}; SecretHub.Test.KeyringCore.serve()'
      '';
    };
  };

  nodes.agent = { pkgs, lib, ... }: {
    imports = [
      agentModule
      (import ./host-keyring-consumers.nix { inherit pythonBackend; })
    ];
    virtualisation.memorySize = 2560;
    virtualisation.cores = 2;
    virtualisation.diskSize = 4096;
    environment.systemPackages = [ pkgs.openssh pkgs.openssl pkgs.nftables agentPackage ];
    services.secrethub-agent = {
      enable = true;
      package = agentPackage;
      inherit cliPackage;
      coreUrl = "https://core:4665";
      enrollmentCaPath = "/run/issuer.pem";
      hostKeyPath = "/run/host-key";
      credentialReadyTimeoutSec = 5;
      credentialProviders.db = {
        # Core allocates the actual binding on first enrollment. Substitute
        # just this public ID in a runtime copy of the generated config.
        entryId = "00000000-0000-4000-8000-000000000000";
        units = [ "keyring-consumer.service" ];
      };
      serviceCredentials.keyring-consumer = {
        credentials.db = "db";
        environment.DB_PASSWORD = "db";
        command = [ "${consumer}" ];
      };
    };
    systemd.services.secrethub-agent = {
      wantedBy = lib.mkForce [ ];
      environment.ERL_FLAGS = "+S 2:2";
      script = lib.mkBefore ''
        if [ -f /run/binding-id ]; then
          id="$(cat /run/binding-id)"
          ${pkgs.jq}/bin/jq --arg id "$id" '.providers.db.entry_id = $id' \
            "$SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS" > /run/secrethub-agent/providers.json
          export SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS=/run/secrethub-agent/providers.json
        fi
      '';
    };
    systemd.services.keyring-consumer = {
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        Type = "exec";
        DynamicUser = true;
        RuntimeDirectory = "keyring-consumer";
        RuntimeDirectoryMode = "0700";
        UMask = "0077";
      };
    };
  };

  testScript = builtins.readFile ./host-keyring-live.py;
}
