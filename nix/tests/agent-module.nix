{ nixpkgs, pkgs, agentModule }:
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
  checks = [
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
  nativeBuildInputs = [ pkgs.openssh pkgs.openssl pkgs.python3 ];
  environmentFile = pkgs.writeText "agent-service-environment.json" (builtins.toJSON service.environment);
  preStartFile = pkgs.writeText "agent-pre-start" service.preStart;
  startFile = pkgs.writeText "agent-start" service.script;
  agentPackage = enabled.services.secrethub-agent.package;
} ''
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
      assert result.returncode == 0, result.stdout + result.stderr
      reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
      assert reports and reports[-1]["passed"], result.stdout
      print("Agent packaged preflight passed (private enrollment CA: %s)" % private_ca)
  PY
  touch "$out"
''
