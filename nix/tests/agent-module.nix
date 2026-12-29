{ nixpkgs, pkgs, agentModule, coreModule }:
let
  inherit (pkgs) lib;
  evaluate = settings: nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      agentModule
      {
        system.stateVersion = "25.11";
        services.secrethub-agent = settings;
      }
    ];
  };
  settings = {
    enable = true;
    coreUrl = "https://core.example.test:4665";
  };
  enabled = (evaluate settings).config;
  service = enabled.systemd.services.secrethub-agent;
  userConfig = (evaluate (settings // { userAgent.enable = true; })).config;
  userService = userConfig.systemd.user.services.secrethub-agent;
  credentialConfig = (evaluate (settings // {
    credentialReadyTimeoutSec = 2;
    credentialProviders.database.entryId = "00000000-0000-4000-8000-000000000001";
    serviceCredentials.demo = {
      credentials.password = "database";
      command = [ "/bin/true" ];
    };
  })).config;
  credentialReadyService = credentialConfig.systemd.services.secrethub-credentials-ready;
  httpBinding = {
    entryId = "00000000-0000-4000-8000-000000000001";
    field = "http_basic";
  };
  httpProviders = {
    reports = httpBinding;
    outbound = {
      entryId = "00000000-0000-4000-8000-000000000002";
      field = "http_proxy";
    };
  };
  httpConfig = (evaluate (settings // { credentialProviders = httpProviders; })).config;
  httpService = httpConfig.systemd.services.secrethub-agent;
  legacy = (evaluate (settings // { agentId = "old-local-id"; })).config;
  privateCA = (evaluate (settings // {
    hostKeyPath = "/run/keys/ssh-host-key";
    enrollmentCaPath = "/run/keys/enrollment-ca.pem";
  })).config.systemd.services.secrethub-agent;
  ssh = (evaluate (settings // {
    ssh.lookup.enable = true;
    ssh.signing.enable = true;
    ssh.sourceUsers = [ "deploy" ];
  })).config;
  sshService = ssh.systemd.services.secrethub-agent;
  customSsh = (evaluate (settings // {
    ssh.lookup = {
      enable = true;
      socketPath = "/run/custom-ssh/lookup/lookup.sock";
      group = "custom-ssh-lookup";
    };
    ssh.signing = {
      enable = true;
      socketPath = "/run/custom-ssh/signing/agent.sock";
      group = "custom-ssh-signing";
    };
    ssh.sourceUsers = [ "deploy" ];
  })).config;
  customSshService = customSsh.systemd.services.secrethub-agent;
  kubernetesSettings = {
    enable = true;
    clusterId = "92fbf0b0-bf6e-431b-86fc-19a9e0b5f6d1";
    nodeName = "node.example";
    nodeUid = "node-uid";
    apiUrl = "https://api.example.test:6443";
    caFile = "/run/keys/kubernetes-ca.pem";
    reviewerCertFile = "/run/keys/reviewer-cert.pem";
    reviewerKeyFile = "/run/keys/reviewer-key.pem";
  };
  kubernetes = (evaluate (settings // { kubernetes = kubernetesSettings; })).config;
  kubernetesService = kubernetes.systemd.services.secrethub-agent;
  kubernetesDirectory = "/run/secrethub-csi-providers";
  kubernetesGroup = "secrethub-csi-provider";
  agentFailures = config:
    lib.filter (item: !item.assertion && lib.hasPrefix "services.secrethub-agent." item.message) config.assertions;
  rejected = overrides:
    agentFailures (evaluate (settings // overrides)).config != [ ];
  evaluateCore = overrides: (nixpkgs.lib.nixosSystem {
    system = pkgs.stdenv.hostPlatform.system;
    modules = [
      coreModule
      {
        system.stateVersion = "25.11";
        services.secrethub = {
          enable = true;
          host = "admin.example.test";
          nodeId = "core-a";
          databaseUrlFile = "/run/keys/database-url";
          secretKeyBaseFile = "/run/keys/secret-key-base";
          auditHmacKeyFile = "/run/keys/audit-hmac-key";
          auditHmacKeyId = "current";
        } // overrides;
      }
    ];
  }).config;
  coreFailures = config:
    lib.filter (item: !item.assertion && lib.hasPrefix "services.secrethub." item.message) config.assertions;
  coreRejected = overrides: coreFailures (evaluateCore overrides) != [ ];
  core = evaluateCore { };
  coreService = core.systemd.services.secrethub;
  migration = core.systemd.services.secrethub-migrate;
  tls = evaluateCore {
    autoStart = false;
    managementOrigin = "https://admin.example.test:8443";
    auditHmacVerificationKeysFile = "/run/keys/history.json";
    agentEndpoint = {
      enable = true;
      host = "core.example.test";
      certificateFile = "/run/keys/server.pem";
      keyFile = "/run/keys/server.key";
      caFile = "/run/keys/issuer.pem";
      openFirewall = true;
    };
  };
  tlsService = tls.systemd.services.secrethub;
  checks = [
    (lib.assertMsg (coreFailures core == [ ] && coreFailures tls == [ ]
      && coreService.environment.SECRET_HUB_MANAGEMENT_ORIGIN == "https://admin.example.test"
      && coreService.environment.SECRET_HUB_MANAGEMENT_BIND_IP == "127.0.0.1"
      && coreService.environment.SECRET_HUB_TRUSTED_PROXY_IP == "127.0.0.1"
      && coreService.environment.SECRET_HUB_AGENT_ENDPOINT_SERVER == "false"
      && !(builtins.elem 4664 core.networking.firewall.allowedTCPPorts)
      && !(builtins.elem 4665 core.networking.firewall.allowedTCPPorts)
      && !(builtins.elem 4664 tls.networking.firewall.allowedTCPPorts)
      && builtins.elem 4665 tls.networking.firewall.allowedTCPPorts
      && tlsService.environment.SECRET_HUB_AGENT_ENDPOINT_SERVER == "true"
      && tlsService.environment.SECRET_HUB_AGENT_ENDPOINT_KEY_PATH == "%d/agent-key"
      && tlsService.environment.AUDIT_HMAC_VERIFICATION_KEYS_FILE == "%d/audit-history"
      && builtins.elem "agent-key:/run/keys/server.key" tlsService.serviceConfig.LoadCredential)
      "Core must keep management private and expose only the explicitly enabled Agent TLS port")
    (lib.assertMsg (migration.wantedBy == [ ] && tlsService.wantedBy == [ ]
      && builtins.elem "multi-user.target" coreService.wantedBy
      && migration.serviceConfig.Type == "oneshot"
      && lib.hasInfix "Release.preflight()" coreService.preStart
      && lib.hasInfix "secrethub_core start" coreService.script
      && !(lib.hasInfix "migrate" coreService.preStart)
      && lib.hasInfix "Release.migrate()" migration.script
      && !(coreService.environment ? DATABASE_URL)
      && !(coreService.environment ? RELEASE_COOKIE)
      && coreService.environment.RELEASE_DISTRIBUTION == "none"
      && coreService.serviceConfig.LoadCredential == migration.serviceConfig.LoadCredential
      && builtins.elem "database-url:/run/keys/database-url" coreService.serviceConfig.LoadCredential
      && coreService.serviceConfig.LimitCORE == 0 && service.serviceConfig.LimitCORE == 0
      && userService.serviceConfig.LimitCORE == 0)
      "Core migration requires explicit operator action and shares the protected runtime inputs")
    (lib.assertMsg (coreRejected { port = 4665; }
      && coreRejected { openFirewall = true; }
      && coreRejected { agentEndpoint = { enable = true; host = "core.example.test"; }; }
      && coreRejected { databaseUrlFile = "/nix/store/example"; }
      && coreRejected { auditHmacKeyFile = "/run/../nix/store/example"; }
      && rejected { hostKeyPath = "/run/../nix/store/example"; })
      "Unsafe listeners and private paths must fail evaluation")

    (lib.assertMsg (userService.environment.SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR == "%S/secrethub-agent/client-auth"
      && lib.hasInfix ''install -d -m 0700 "$SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR"'' userService.preStart)
      "The real user Agent requires its own prepared client-auth bundle directory")
    (lib.assertMsg (builtins.elem "secrethub-credentials-ready.service" credentialConfig.systemd.services.demo.requires
      && builtins.elem "secrethub-credentials-ready.service" credentialConfig.systemd.services.demo.after
      && builtins.elem "secrethub-agent.service" credentialReadyService.requires
      && credentialReadyService.serviceConfig.Type == "oneshot"
      && !credentialReadyService.serviceConfig.RemainAfterExit
      && credentialReadyService.serviceConfig.TimeoutStartSec == 7
      && credentialReadyService.unitConfig.StartLimitIntervalSec == 0
      && lib.hasInfix "wait-credentials" credentialReadyService.serviceConfig.ExecStart
      && lib.hasInfix "2000" credentialReadyService.serviceConfig.ExecStart)
      "Consumers must wait for fresh bounded readiness before LoadCredential runs")
    (lib.assertMsg (!(enabled.systemd.services ? secrethub-credentials-ready))
      "No readiness unit is needed without systemd credential consumers")
    (lib.assertMsg (agentFailures httpConfig == [ ]
      && httpService.environment ? SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS
      && builtins.elem "secrethub-credentials" httpService.serviceConfig.RuntimeDirectory
      && httpService.serviceConfig.RuntimeDirectoryMode == "0700")
      "Caddy decisions require private Agent credential provider sockets")
    (lib.assertMsg (rejected {
      credentialProviders.reports = httpBinding // { units = [ "caddy.service" ]; };
    }) "Decision sockets do not accept systemd credential selectors")
    (lib.assertMsg (rejected {
      credentialProviders = httpProviders;
      serviceCredentials.demo = {
        credentials.password = "outbound";
        command = [ "/bin/false" ];
      };
    }) "An HTTP authentication decision must never be passed as a service credential")
    (lib.assertMsg (lib.any (package: lib.hasInfix "getent" (toString package)) sshService.path)
      "The hardened Agent must retain its NSS lookup executable")
    (lib.assertMsg (rejected { ssh.lookup.enable = true; ssh.sourceUsers = [ "nobody" ]; })
      "The public helper account must not receive source signing group membership")
    (lib.assertMsg (sshService.serviceConfig.DynamicUser && sshService.serviceConfig.UMask == "0077" && sshService.serviceConfig.StateDirectoryMode == "0700")
      "SSH must preserve DynamicUser and private persistent state")
    (lib.assertMsg (sshService.environment.SECRET_HUB_AGENT_SSH_LOOKUP_ENABLED == "true" && sshService.environment.SECRET_HUB_AGENT_SSH_SIGNING_ENABLED == "true")
      "SSH capabilities must be explicitly enabled")
    (lib.assertMsg (builtins.elem "secrethub-ssh-lookup" ssh.users.users.nobody.extraGroups && !(builtins.elem "secrethub-ssh-signing" ssh.users.users.nobody.extraGroups))
      "Nobody must only receive public lookup group access")
    (lib.assertMsg (builtins.elem "secrethub-ssh-lookup" ssh.users.users.deploy.extraGroups && builtins.elem "secrethub-ssh-signing" ssh.users.users.deploy.extraGroups)
      "Source accounts need both signing and public known-host lookup access")
    (lib.assertMsg (builtins.elem "secrethub-ssh" sshService.serviceConfig.RuntimeDirectory && builtins.elem "secrethub-ssh-signing" sshService.serviceConfig.RuntimeDirectory)
      "Shared SSH directories must be separate from private Agent runtime state")
    (lib.assertMsg (sshService.serviceConfig.RuntimeDirectoryMode == "0700")
      "Private Agent runtime state must keep RuntimeDirectoryMode 0700")
    (lib.assertMsg (
      !(lib.hasInfix "0750" sshService.preStart)
      && !(lib.hasInfix "chgrp" sshService.preStart)
      && lib.hasInfix "chgrp ${lib.escapeShellArg "secrethub-ssh-lookup"} ${lib.escapeShellArg "/run/secrethub-ssh"}" sshService.script
      && lib.hasInfix "chmod 0750 ${lib.escapeShellArg "/run/secrethub-ssh"}" sshService.script
      && lib.hasInfix "chgrp ${lib.escapeShellArg "secrethub-ssh-signing"} ${lib.escapeShellArg "/run/secrethub-ssh-signing"}" sshService.script
      && lib.hasInfix "chmod 0750 ${lib.escapeShellArg "/run/secrethub-ssh-signing"}" sshService.script
    )
      "SSH parent directories must be granted group traversal in ExecStart, not ExecStartPre")
    (lib.assertMsg (
      builtins.elem "custom-ssh/lookup" customSshService.serviceConfig.RuntimeDirectory
      && builtins.elem "custom-ssh/signing" customSshService.serviceConfig.RuntimeDirectory
      && lib.hasInfix "chgrp ${lib.escapeShellArg "custom-ssh-lookup"} ${lib.escapeShellArg "/run/custom-ssh/lookup"}" customSshService.script
      && lib.hasInfix "chmod 0750 ${lib.escapeShellArg "/run/custom-ssh/lookup"}" customSshService.script
      && lib.hasInfix "chgrp ${lib.escapeShellArg "custom-ssh-signing"} ${lib.escapeShellArg "/run/custom-ssh/signing"}" customSshService.script
      && lib.hasInfix "chmod 0750 ${lib.escapeShellArg "/run/custom-ssh/signing"}" customSshService.script
    )
      "Configurable SSH parent directories must receive their own group and mode 0750 in ExecStart")
    (lib.assertMsg (rejected { ssh.lookup.enable = true; ssh.signing.enable = true; ssh.signing.socketPath = "/run/secrethub-ssh/signing.sock"; })
      "Lookup and signing parent directories must differ")
    (lib.assertMsg (rejected { ssh.lookup.enable = true; ssh.signing.enable = true; ssh.signing.socketPath = "/run/secrethub-ssh/nested/signing.sock"; })
      "Lookup and signing parent directories must not nest inside one another")

    (lib.assertMsg ((service.environment.SECRET_HUB_AGENT_CORE_URL or null) == settings.coreUrl)
      "The Agent service must pass the current HTTPS enrollment input")
    (lib.assertMsg (!(service.environment ? AGENT_ID) && !(service.environment ? CORE_URL))
      "Legacy environment variables must not override Core-issued identity")
    (lib.assertMsg (service.environment.RELEASE_DISTRIBUTION == "none")
      "Agent distribution must stay disabled")
    (lib.assertMsg (service.environment.RELEASE_TMP == "/run/secrethub-agent")
      "Release configuration must be writable outside the Nix store")
    (lib.assertMsg (service.environment.SECRET_HUB_AGENT_HOST_KEY_PATH == "%d/ssh-host-key")
      "The unprivileged Agent must read the systemd credential copy")
    (lib.assertMsg (service.serviceConfig.LoadCredential == [ "ssh-host-key:/etc/ssh/ssh_host_rsa_key" ])
      "The SSH private key must be loaded at runtime")
    (lib.assertMsg (service.serviceConfig.StateDirectoryMode == "0700")
      "Persistent Agent identity must be private")
    (lib.assertMsg (!(service.environment ? SECRET_HUB_AGENT_ENROLLMENT_CA_PATH))
      "Public enrollment HTTPS must use the normal trust store")
    (lib.assertMsg (privateCA.environment.SECRET_HUB_AGENT_ENROLLMENT_CA_PATH == "%d/enrollment-ca")
      "Private enrollment CA must reach the runtime configuration")
    (lib.assertMsg (privateCA.serviceConfig.LoadCredential == [
      "ssh-host-key:/run/keys/ssh-host-key"
      "enrollment-ca:/run/keys/enrollment-ca.pem"
    ]) "Custom credential sources must be preserved")
    (lib.assertMsg (legacy.systemd.services.secrethub-agent.environment == service.environment)
      "Deprecated agentId must not change runtime identity")
    (lib.assertMsg (!((evaluate { enable = false; }).config.systemd.services ? secrethub-agent))
      "A disabled Agent module must not require deployment inputs")
    (lib.assertMsg (rejected { coreUrl = "http://core.example.test:4665"; })
      "Insecure enrollment must fail evaluation")
    (lib.assertMsg (rejected { hostKeyPath = "/nix/store/private-host-key"; })
      "SSH private keys must not come from the Nix store")
    (lib.assertMsg (agentFailures enabled == [ ])
      "The minimal supported Agent configuration must satisfy its assertions")

    (lib.assertMsg (!(enabled.users.groups ? ${kubernetesGroup}) && !lib.any (lib.hasInfix kubernetesDirectory) enabled.systemd.tmpfiles.rules
      && !(service.environment ? SECRET_HUB_AGENT_KUBERNETES_ENABLED))
      "Disabled Kubernetes delivery must leave no CSI group, directory or runtime configuration")
    (lib.assertMsg (agentFailures kubernetes == [ ] && kubernetes.users.groups ? ${kubernetesGroup}
      && builtins.elem "d ${kubernetesDirectory} 0770 root ${kubernetesGroup} -" kubernetes.systemd.tmpfiles.rules
      && builtins.elem "systemd-tmpfiles-setup.service" kubernetesService.after)
      "CSI provider directory must be stable, support the dedicated group and be prepared before Agent startup")
    (lib.assertMsg (kubernetesService.serviceConfig.DynamicUser && kubernetesService.serviceConfig.UMask == "0077"
      && kubernetesService.serviceConfig.LimitCORE == 0 && kubernetesService.serviceConfig.SupplementaryGroups == [ kubernetesGroup ]
      && kubernetesService.serviceConfig.ReadWritePaths == [ kubernetesDirectory ]
      && kubernetesService.serviceConfig.RuntimeDirectory == service.serviceConfig.RuntimeDirectory
      && !(kubernetesService.serviceConfig ? RuntimeDirectoryPreserve))
      "CSI may grant only its separate directory while preserving DynamicUser and runtime-directory lifecycle")
    (lib.assertMsg (kubernetesService.serviceConfig.LoadCredential == service.serviceConfig.LoadCredential ++ [
      "kubernetes-ca:/run/keys/kubernetes-ca.pem"
      "kubernetes-reviewer-cert:/run/keys/reviewer-cert.pem"
      "kubernetes-reviewer-key:/run/keys/reviewer-key.pem"
    ]) "Reviewer material must be passed through separately named systemd credential files")
    (lib.assertMsg (kubernetesService.environment == service.environment // {
      SECRET_HUB_AGENT_KUBERNETES_ENABLED = "true";
      SECRET_HUB_AGENT_KUBERNETES_CLUSTER_ID = kubernetesSettings.clusterId;
      SECRET_HUB_AGENT_KUBERNETES_NODE_NAME = kubernetesSettings.nodeName;
      SECRET_HUB_AGENT_KUBERNETES_NODE_UID = kubernetesSettings.nodeUid;
      SECRET_HUB_AGENT_KUBERNETES_API_URL = kubernetesSettings.apiUrl;
      SECRET_HUB_AGENT_KUBERNETES_AUDIENCE = "secrethub";
    }) "CSI must pass only nonsecret identity and endpoint settings through the service environment")
    (lib.assertMsg (rejected { kubernetes.enable = true; }
      && rejected { kubernetes = kubernetesSettings // { apiUrl = "https://user@api.example.test"; }; }
      && rejected { kubernetes = kubernetesSettings // { reviewerKeyFile = "/nix/store/forbidden.pem"; }; }
      && rejected { kubernetes = kubernetesSettings // { reviewerKeyFile = "/etc/../nix/store/forbidden.pem"; }; })
      "An enabled CSI profile must explicitly set runtime credentials and a fixed HTTPS origin")
    (lib.assertMsg (rejected { kubernetes = kubernetesSettings; ssh.lookup.enable = true; ssh.lookup.group = kubernetesGroup; }
      && rejected { kubernetes = kubernetesSettings; ssh.signing.enable = true; ssh.signing.socketPath = "${kubernetesDirectory}/shared/agent.sock"; })
      "An SSH socket or group cannot overlap the CSI provider directory and access group")
  ];
in
assert lib.all (result: result) checks;
pkgs.runCommand "secrethub-agent-module-check" {
  nativeBuildInputs = [ pkgs.openssh pkgs.openssl pkgs.python3 pkgs.postgresql_16 ];
  coreEnvironmentFile = pkgs.writeText "core-environment.json" (builtins.toJSON coreService.environment);
  corePreStartFile = pkgs.writeText "core-pre-start" coreService.preStart;
  migrationEnvironmentFile = pkgs.writeText "migration-environment.json" (builtins.toJSON migration.environment);
  migrationFile = pkgs.writeText "core-migrate" migration.script;
  environmentFile = pkgs.writeText "agent-service-environment.json" (builtins.toJSON service.environment);
  preStartFile = pkgs.writeText "agent-pre-start" service.preStart;
  startFile = pkgs.writeText "agent-start" service.script;
  userEnvironmentFile = pkgs.writeText "user-agent-environment.json" (builtins.toJSON userService.environment);
  userPreStartFile = pkgs.writeText "user-agent-pre-start" userService.preStart;
  userStartFile = pkgs.writeText "user-agent-start" userService.script;
  agentPackage = enabled.services.secrethub-agent.package;
} ''
  # A fixed first byte of 0xf8 encodes to a leading '+' in standard Base64.
  # Force this case without depending on a lucky random draw.
  (
    head() { printf '\370'; printf '%031d' 0; }
    ${builtins.readFile ../release-cookie.sh}
    [[ "$RELEASE_COOKIE" =~ ^[0-9a-f]{64}$ ]]
  )
  # Use the evaluated service environment and startup preparation, replacing only
  # systemd-managed directories with sandbox-owned temporary directories.
  export agentTestRoot="$TMPDIR/agent-test"
  mkdir -p "$agentTestRoot/credentials" "$agentTestRoot/state" "$agentTestRoot/run"
  chmod 700 "$agentTestRoot/state" "$agentTestRoot/run"
  ssh-keygen -q -t rsa -b 2048 -N "" -f "$agentTestRoot/credentials/ssh-host-key"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj /CN=Enrollment-Test-CA \
    -keyout "$agentTestRoot/ca.key" -out "$agentTestRoot/credentials/enrollment-ca" 2>/dev/null

  python3 - <<'PY'
  import json
  import os
  import subprocess
  from pathlib import Path

  root = os.environ["agentTestRoot"]
  replacements = {
      "/var/lib/secrethub-agent": root + "/state",
      "/run/secrethub-agent": root + "/run",
      "%d": root + "/credentials",
  }

  def remap(value):
      for source, destination in replacements.items():
          value = value.replace(source, destination)
      return value

  env = {key: remap(value) for key, value in json.loads(Path(os.environ["environmentFile"]).read_text()).items()}
  env.update(CREDENTIALS_DIRECTORY=root + "/credentials", ERL_FLAGS="+S 2:2")
  preparation = remap(Path(os.environ["preStartFile"]).read_text())
  subprocess.run(["${pkgs.bash}/bin/bash", "-eu", "-c", preparation], env=env, check=True)
  start = remap(Path(os.environ["startFile"]).read_text())
  # Exercise the actual launcher and runtime config without starting enrollment.
  probe = "SecretHub.Agent.Preflight.run()"
  start = start.replace('/bin/secrethub_agent start', "/bin/secrethub_agent eval '" + probe + "'")
  assert " eval " in start
  for private_ca in (False, True):
      if private_ca:
          env["SECRET_HUB_AGENT_ENROLLMENT_CA_PATH"] = root + "/credentials/enrollment-ca"
      result = subprocess.run(["${pkgs.bash}/bin/bash", "-eu", "-c", start], env=env, text=True, capture_output=True)
      assert result.returncode == 0, "packaged Agent preflight failed"
      reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
      assert reports and reports[-1]["passed"], result.stdout
      print("Agent packaged preflight passed (private enrollment CA: %s)" % private_ca)

  # Exercise the actual user profile, including its required bundle directory
  # and generated user-owned key, rather than validating only a stub's env.
  user_state = Path(root) / "user-state"
  user_runtime = Path(root) / "user-run"
  for directory in [user_state / "secrethub-agent", user_runtime / "secrethub"]:
      directory.mkdir(parents=True, mode=0o700)
  user_env = {
      key: value.replace("%S", str(user_state)).replace("%t", str(user_runtime))
      for key, value in json.loads(Path(os.environ["userEnvironmentFile"]).read_text()).items()
  }
  user_env["ERL_FLAGS"] = "+S 2:2"
  subprocess.run(["${pkgs.bash}/bin/bash", "-eu", "-c", Path(os.environ["userPreStartFile"]).read_text()],
                 env=user_env, check=True)
  user_start = Path(os.environ["userStartFile"]).read_text().replace(
      '/bin/secrethub_agent start', "/bin/secrethub_agent eval '" + probe + "'")
  result = subprocess.run(["${pkgs.bash}/bin/bash", "-eu", "-c", user_start],
                          env=user_env, text=True, capture_output=True)
  assert result.returncode == 0, "packaged Agent preflight failed"
  reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
  assert reports and reports[-1]["passed"] and reports[-1]["checks"]["bundle_directory"], result.stdout
  print("User Agent packaged preflight passed")

  # The installed helper must work without enrollment/configuration inputs.
  # This catches release hooks that are absent or run after runtime loading.
  helper_env = {"PATH": env["PATH"], "ERL_FLAGS": "+S 2:2"}
  result = subprocess.run(
      [os.environ["agentPackage"] + "/bin/secrethub_agent", "wait-credentials",
       "--socket", root + "/missing-agent.sock", "--timeout-ms", "20"],
      env=helper_env, text=True, capture_output=True, timeout=10)
  assert result.returncode == 1 and "readiness timed out" in result.stderr, result.stdout + result.stderr
  assert result.stdout == "", result.stdout
  PY
  # Keep the database local to this build and exercise the actual Core module
  # scripts against the packaged release, without a VM, TCP, or production keys.
  export PGDATA="$TMPDIR/pg"
  initdb --no-locale --encoding=UTF8 --username=secrethub --auth=trust > /dev/null
  pg_ctl -l "$TMPDIR/pg.log" -o "-c listen_addresses= -k $TMPDIR" -w start
  trap 'pg_ctl -m immediate -w stop' EXIT

  python3 - <<'PY'
  import base64
  import json
  import os
  import subprocess
  from pathlib import Path

  root = Path(os.environ["TMPDIR"])
  creds = root / "credentials"
  creds.mkdir(mode=0o700)
  (creds / "database-url").write_text("postgresql://secrethub@localhost/postgres?socket_dir=" + str(root))
  (creds / "secret-key-base").write_bytes(base64.b64encode(os.urandom(64)))
  (creds / "audit-hmac-key").write_bytes(base64.b64encode(os.urandom(32)))

  def run_unit(environment, script, expected):
      values = json.loads(Path(os.environ[environment]).read_text())
      env = {k: v.replace("/run/secrethub", str(root / "secrethub")).replace("%d", str(creds))
             for k, v in values.items()}
      env["ERL_FLAGS"] = "+S 2:2"
      Path(env["RELEASE_TMP"]).mkdir(mode=0o700, exist_ok=True)
      result = subprocess.run(["${pkgs.bash}/bin/bash", "-eu", os.environ[script]],
                              cwd=env["RELEASE_TMP"], env=env, text=True, capture_output=True, timeout=180)
      assert result.returncode == expected, "unexpected Core release exit status"
      return result.stdout

  def preflight(passed):
      output = run_unit("coreEnvironmentFile", "corePreStartFile", 0 if passed else 1)
      reports = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
      report = reports[-1]
      assert report["role"] == "core" and report["passed"] == passed, report
      assert report["checks"]["database_schema"] == passed, report

  preflight(False)
  run_unit("migrationEnvironmentFile", "migrationFile", 0)
  preflight(True)
  print("Packaged Core refused the empty schema and passed after explicit migration")
  PY
  touch "$out"
''
