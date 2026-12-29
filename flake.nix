{
  description = "SecretHub - Enterprise Machine-to-Machine Secrets Management";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/release-26.11";
    nixpkgs-intel-darwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, nixpkgs-intel-darwin, flake-utils }:
    let
      # Even an absolute string can retain context from a Nix store dependency.
      runtimeCredentialValid = path:
        path != null && !builtins.hasContext path
        && builtins.match "/[^[:cntrl:]%]+" path != null
        && !(nixpkgs.lib.hasPrefix "/nix/store/" "${path}/")
        && !(nixpkgs.lib.any (part: builtins.elem part [ "" "." ".." ])
          (builtins.tail (nixpkgs.lib.splitString "/" path)));
    in
    flake-utils.lib.eachSystem [
      "x86_64-linux"
      "aarch64-linux"
      "x86_64-darwin"
      "aarch64-darwin"
    ]
      (system:
        let
          pkgs = import (if system == "x86_64-darwin" then nixpkgs-intel-darwin else nixpkgs) {
            inherit system;
          };
          lib = pkgs.lib;
          beamPackages = pkgs.beam.packages.erlang_28;

          version = builtins.head (builtins.match ".*version: \"([^\"]+)\".*" (builtins.readFile ./mix.exs));

          src = lib.cleanSourceWith {
            src = self;
            filter = path: type:
              let
                baseName = builtins.baseNameOf path;
                relPath = lib.removePrefix (toString self + "/") (toString path);
              in
              # Exclude build artifacts and dev-only files
              !(lib.hasPrefix "_build" relPath)
              && !(lib.hasPrefix "deps" relPath)
              && !(lib.hasPrefix ".devenv" relPath)
              && !(lib.hasPrefix ".direnv" relPath)
              && !(lib.hasPrefix ".trees" relPath)
              && !(lib.hasPrefix "node_modules" relPath)
              && !(lib.hasPrefix "result" relPath)
              && !(lib.hasPrefix "cover" relPath)
              && baseName != ".git"
              && baseName != ".elixir_ls";
          };

          # Shared Mix dependencies (FOD - fixed-output derivation)
          mixDeps = beamPackages.fetchMixDeps {
            pname = "secrethub-mix-deps";
            inherit version src;
            sha256 = "sha256-I2itkuD6zLTItYzvZmgh1moiczzBhOXuu4vvaA/ZjgI=";
            mixEnv = "prod";
          };

          # Published checksum manifests pin every native compiler and MDEx artifact.
          nativeArtifacts = (builtins.fromJSON (builtins.readFile ./nix/native-artifacts.json)).${system};
          nativeCache = pkgs.linkFarm "secrethub-precompiled-nifs" (map (artifact: {
            inherit (artifact) name;
            path = pkgs.fetchurl {
              inherit (artifact) url sha256;
            };
          }) nativeArtifacts);
          prepareNifs = ''
            export RUSTLER_PRECOMPILED_GLOBAL_CACHE_PATH="${nativeCache}"
            export ZIGLER_PRECOMPILED_GLOBAL_CACHE_PATH="${nativeCache}"
            export ELIXIR_MAKE_CACHE_DIR="${nativeCache}"
            export LD_LIBRARY_PATH="${lib.makeLibraryPath (lib.optionals pkgs.stdenv.isLinux [ pkgs.stdenv.cc.cc.lib ])}"
          '';

          # Populate the Mix npm cache from lockfile integrity values. The
          # private Tailwind compiler runtime is pinned separately from app deps.
          npmCache = import ./nix/npm-cache.nix {
            inherit pkgs;
            lockfiles = [ ./package-lock.json ./nix/tailwind-runtime.json ];
          };

          # Keep OCI entrypoints and writable paths in sync with the production
          # images. mixRelease removes its build-time cookie from the Nix store.
          releaseImage = { role, uid, environment, extraConfig ? { } }:
            let
              name = "secrethub-${role}";
              binary = "/bin/secrethub_${role}";
              entrypoint = pkgs.writeShellScript "${name}-entrypoint" ''
                set -eo pipefail
                umask 077
                RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)"
                export RELEASE_COOKIE
                # Older Nix image invocations supplied the full executable path.
                if [ "$1" = "${binary}" ]; then shift; fi
                exec ${binary} "$@"
              '';
            in
            pkgs.dockerTools.buildLayeredImage {
              inherit name;
              tag = version;
              contents = [
                self.packages.${system}.${name}
                pkgs.cacert
                pkgs.busybox
              ];
              extraCommands = ''
                mkdir -p app/tmp var/lib/secrethub var/run/secrethub
              '' + lib.optionalString (role == "agent") ''
                mkdir -p var/lib/secrethub/agent var/lib/secrethub/pki/client-auth
              '';
              fakeRootCommands = ''
                chown -R ${uid}:${uid} app/tmp var/lib/secrethub var/run/secrethub
                chmod -R 0700 app/tmp var/lib/secrethub var/run/secrethub
              '';
              config = {
                User = "${uid}:${uid}";
                WorkingDir = "/app";
                Entrypoint = [ "${entrypoint}" ];
                Cmd = [ "start" ];
                Env = [
                  "PATH=/bin"
                  "HOME=/app"
                  "LANG=C.UTF-8"
                  "MIX_ENV=prod"
                  "RELEASE_DISTRIBUTION=none"
                  "ERL_CRASH_DUMP=/dev/null"
                  "TMPDIR=/app/tmp"
                  "RELEASE_TMP=/app/tmp"
                  "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                ] ++ environment;
              } // extraConfig;
            };

        in
        {
          packages = {
            # SecretHub Core: central service (core + web + shared)
            secrethub-core = beamPackages.mixRelease {
              pname = "secrethub-core";
              inherit version src;
              mixEnv = "prod";
              mixFodDeps = mixDeps;
              mixReleaseName = "secrethub_core";
              preConfigure = prepareNifs;

              nativeBuildInputs = lib.optionals pkgs.stdenv.isLinux [ pkgs.autoPatchelfHook ];
              buildInputs = lib.optionals pkgs.stdenv.isLinux [
                pkgs.stdenv.cc.cc.lib
                pkgs.ncurses
                pkgs.zlib
                (lib.getLib pkgs.systemd)
              ];
              SECRET_HUB_GIT_REF = self.rev or self.dirtyRev or "";
              SECRET_HUB_GIT_SHA = self.rev or self.dirtyRev or "";
              SOURCE_DATE_EPOCH = toString (self.lastModified or 0);

              postBuild = ''
                export NPM_EX_CACHE_DIR="$TMPDIR/npm-cache"
                export DUSKMOON_BUNDLER_JS_RUNTIME_DIR="$TMPDIR/bundler-js-runtimes"
                mkdir -p "$NPM_EX_CACHE_DIR"
                cp -r ${npmCache}/. "$NPM_EX_CACHE_DIR/"
                chmod -R u+w "$NPM_EX_CACHE_DIR"

                mix npm.ci
                elixir -pa "_build/prod/lib/*/ebin" nix/prepare-tailwind-runtime.exs ${./nix/tailwind-runtime.json}
                mix do compile, duskmoon_bundler.build secrethub_web --tailwind
                cd apps/secrethub_web
                mix phx.digest --no-compile
                cd ../..
              '';
            };

            # SecretHub Agent: local daemon (agent + shared)
            secrethub-agent = beamPackages.mixRelease {
              pname = "secrethub-agent";
              inherit version src;
              mixEnv = "prod";
              mixFodDeps = mixDeps;
              mixReleaseName = "secrethub_agent";
              preConfigure = prepareNifs;
            };

            # Native outer launcher for `secrethub exec` and systemd main processes.
            secrethub-exec = pkgs.stdenv.mkDerivation {
              pname = "secrethub-exec";
              inherit version;
              src = ./native/secrethub-exec;
              makeFlags = [ "PREFIX=${placeholder "out"}" ];
              doCheck = true;
              checkTarget = "test";
              nativeCheckInputs = [ pkgs.procps ];
            };

            # Python keyring backend; select it explicitly in the application.
            python-keyrings-secrethub = pkgs.python3Packages.buildPythonPackage {
              pname = "keyrings.secrethub";
              # The standalone backend has its own PEP 440 version.
              version = (builtins.fromTOML (builtins.readFile ./integrations/python-keyring/pyproject.toml)).project.version;
              pyproject = true;
              src = ./integrations/python-keyring;
              build-system = [ pkgs.python3Packages.setuptools ];
              dependencies = [ pkgs.python3Packages.keyring ];
              nativeCheckInputs = [ pkgs.python3Packages.pytestCheckHook ];
              pythonImportsCheck = [ "keyrings.secrethub" ];
            };

            # SecretHub CLI: escript command-line tool
            secrethub-cli = beamPackages.mixRelease {
              pname = "secrethub-cli";
              inherit version src;
              mixEnv = "prod";
              mixFodDeps = mixDeps;
              preConfigure = prepareNifs;

              # Build escript from the CLI app subdirectory
              postBuild = ''
                cd apps/secrethub_cli
                mix escript.build --no-deps-check
                cd ../..
              '';

              # The escript embeds Elixir; pin its Erlang interpreter so no source
              # checkout, mix or ambient escript is needed on the target host.
              # Thin wrappers select the Git/Docker helper entry points and route
              # `secrethub exec` through the native launcher.
              installPhase = ''
                runHook preInstall
                mkdir -p $out/bin $out/libexec
                { echo "#!${beamPackages.erlang}/bin/escript"; tail -n +2 apps/secrethub_cli/secrethub; } \
                  > $out/libexec/secrethub-cli
                chmod 0755 $out/libexec/secrethub-cli
                ln -s ${self.packages.${system}.secrethub-exec}/bin/secrethub-exec $out/libexec/secrethub-exec
                sh ${./scripts/host-keyring/install-wrappers.sh} \
                  $out/libexec/secrethub-cli $out/libexec/secrethub-exec $out/bin
                runHook postInstall
              '';
            };

            default = self.packages.${system}.secrethub-core;

            # Docker/OCI images
            docker-core = releaseImage {
              role = "core";
              uid = "1001";
              environment = [ "SECRETHUB_ROLE=core" "PHX_SERVER=true" "PORT=4664" ];
              extraConfig.ExposedPorts."4665/tcp" = { };
            };

            docker-agent = releaseImage {
              role = "agent";
              uid = "1002";
              environment = [
                "SECRET_HUB_AGENT_STATE_DIR=/var/lib/secrethub/agent"
                "SECRET_HUB_AGENT_SOCKET_PATH=/var/run/secrethub/agent.sock"
                "SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR=/var/lib/secrethub/pki/client-auth"
              ];
            };
          };

          checks = lib.optionalAttrs pkgs.stdenv.isLinux {
            agent-module = import ./nix/tests/agent-module.nix {
              inherit nixpkgs pkgs;
              coreModule = self.nixosModules.default;
              agentModule = self.nixosModules.agent;
            };

            host-keyring-systemd = import ./nix/tests/host-keyring-systemd.nix {
              inherit pkgs;
              agentModule = self.nixosModules.agent;
              launcher = self.packages.${system}.secrethub-exec;
              agentPackage = self.packages.${system}.secrethub-agent;
              pythonBackend = self.packages.${system}.python-keyrings-secrethub;
            };

            host-keyring-live = import ./nix/tests/host-keyring-live.nix {
              inherit pkgs;
              agentModule = self.nixosModules.agent;
              corePackage = self.packages.${system}.secrethub-core;
              agentPackage = self.packages.${system}.secrethub-agent;
              cliPackage = self.packages.${system}.secrethub-cli;
              pythonBackend = self.packages.${system}.python-keyrings-secrethub;
            };

            ssh-sockets-systemd = import ./nix/tests/ssh-sockets-systemd.nix {
              inherit pkgs;
              agentModule = self.nixosModules.agent;
            };

            kubernetes-provider-systemd = import ./nix/tests/kubernetes-provider-systemd.nix {
              inherit pkgs;
              agentModule = self.nixosModules.agent;
              agentPackage = self.packages.${system}.secrethub-agent;
            };
          };

          # Dev shell (standalone alternative to devenv)
          devShells.default = pkgs.mkShell {
            packages = [
              beamPackages.elixir_1_18
              beamPackages.erlang
              pkgs.postgresql_16
              pkgs.openssl
              pkgs.git
            ] ++ lib.optionals pkgs.stdenv.isLinux [
              pkgs.inotify-tools
            ] ++ lib.optionals pkgs.stdenv.isDarwin [
              pkgs.apple-sdk
            ];
          };
        })
    // {
      # Overlay: adds secrethub packages to nixpkgs
      overlays.default = final: prev: {
        secrethub-core = self.packages.${prev.system}.secrethub-core;
        secrethub-agent = self.packages.${prev.system}.secrethub-agent;
        secrethub-cli = self.packages.${prev.system}.secrethub-cli;
        secrethub-exec = self.packages.${prev.system}.secrethub-exec;
      };

      # NixOS module for SecretHub Core service
      nixosModules.default = { config, lib, pkgs, ... }:
        let
          cfg = config.services.secrethub;
          endpoint = cfg.agentEndpoint;
          credentialOption = description: lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            inherit description;
          };
          credentials = {
            database-url = cfg.databaseUrlFile;
            secret-key-base = cfg.secretKeyBaseFile;
            audit-hmac-key = cfg.auditHmacKeyFile;
          } // lib.optionalAttrs (cfg.auditHmacVerificationKeysFile != null) {
            audit-history = cfg.auditHmacVerificationKeysFile;
          } // lib.optionalAttrs endpoint.enable {
            agent-cert = endpoint.certificateFile;
            agent-key = endpoint.keyFile;
            agent-ca = endpoint.caFile;
          };
          # mixRelease removes the build cookie. Distribution is disabled.
          launch = command: ''
            set -eo pipefail
            RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)"
            export RELEASE_COOKIE
            exec ${cfg.package}/bin/secrethub_core ${command}
          '';
          common = name: {
            after = [ "network-online.target" "postgresql.service" "postgresql-setup.service" ];
            wants = [ "network-online.target" ] ++ lib.optional config.services.postgresql.enable "postgresql.service";
            path = [ pkgs.coreutils ];
            environment = {
              SECRETHUB_ROLE = "core";
              PHX_SERVER = "true";
              PORT = toString cfg.port;
              SECRET_HUB_MANAGEMENT_ORIGIN = cfg.managementOrigin;
              SECRET_HUB_MANAGEMENT_BIND_IP = "127.0.0.1";
              SECRET_HUB_TRUSTED_PROXY_IP = "127.0.0.1";
              SECRET_HUB_CLUSTER_NODE_ID = cfg.nodeId;
              SECRET_HUB_AGENT_ENDPOINT_SERVER = lib.boolToString endpoint.enable;
              SECRET_HUB_AGENT_ENDPOINT_PORT = toString endpoint.port;
              DATABASE_URL_FILE = "%d/database-url";
              SECRET_KEY_BASE_FILE = "%d/secret-key-base";
              AUDIT_HMAC_KEY_FILE = "%d/audit-hmac-key";
              AUDIT_HMAC_KEY_ID = cfg.auditHmacKeyId;
              RELEASE_DISTRIBUTION = "none";
              RELEASE_TMP = "/run/${name}";
              TMPDIR = "/run/${name}";
              ERL_CRASH_DUMP = "/dev/null";
              LANG = "C.UTF-8";
            } // lib.optionalAttrs (cfg.auditHmacVerificationKeysFile != null) {
              AUDIT_HMAC_VERIFICATION_KEYS_FILE = "%d/audit-history";
            } // lib.optionalAttrs endpoint.enable {
              SECRET_HUB_AGENT_ENDPOINT_HOST = endpoint.host;
              SECRET_HUB_AGENT_ENDPOINT_CERT_PATH = "%d/agent-cert";
              SECRET_HUB_AGENT_ENDPOINT_KEY_PATH = "%d/agent-key";
              SECRET_HUB_AGENT_ENDPOINT_CA_CERT_PATH = "%d/agent-ca";
            };
            serviceConfig = {
              DynamicUser = true;
              User = "secrethub";
              RuntimeDirectory = name;
              RuntimeDirectoryMode = "0700";
              WorkingDirectory = "/run/${name}";
              UMask = "0077";
              LimitCORE = 0;
              LoadCredential = lib.mapAttrsToList (id: path: "${id}:${toString path}") credentials;
            };
          };
          core = common "secrethub";
          migrate = common "secrethub-migrate";
        in
        {
          imports = [
            (lib.mkRemovedOptionModule [ "services" "secrethub" "databaseUrl" ]
              "Use databaseUrlFile with a quoted, absolute runtime path. Rotate the old database password.")
          ];

          options.services.secrethub = {
            autoStart = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = "Start Core at boot. Disable during initial setup or a planned migration.";
            };
            enable = lib.mkEnableOption "SecretHub Core service";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.secrethub-core;
              defaultText = lib.literalExpression "secrethub.packages.\${system}.secrethub-core";
              description = "SecretHub Core package to use.";
            };

            port = lib.mkOption {
              type = lib.types.port;
              default = 4664;
              description = "Loopback HTTP port behind the local operator mTLS proxy.";
            };

            host = lib.mkOption {
              type = lib.types.str;
              default = "localhost";
              description = "External hostname used to derive the default management origin.";
            };

            managementOrigin = lib.mkOption {
              type = lib.types.str;
              default = "https://${cfg.host}";
              defaultText = lib.literalExpression "\"https://\${cfg.host}\"";
              description = "Canonical HTTPS origin served by Caddy with mandatory operator mTLS.";
            };
            databaseUrlFile = credentialOption "Absolute runtime path to the PostgreSQL URL file.";
            secretKeyBaseFile = credentialOption "Absolute runtime path to a stable SECRET_KEY_BASE file.";
            auditHmacKeyFile = credentialOption "Absolute runtime path to the base64 audit signing key.";
            auditHmacVerificationKeysFile = credentialOption "Optional runtime file mapping historical key IDs to base64 keys as JSON.";
            auditHmacKeyId = lib.mkOption {
              type = lib.types.str;
              description = "ID of the current audit signing key.";
            };

            nodeId = lib.mkOption {
              type = lib.types.str;
              description = "Stable deployment-owned identity unique to this Core replica.";
              example = "core-replica-a";
            };

            openFirewall = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Legacy option. Management is loopback-only and this must remain false.";
            };
            agentEndpoint = {
              enable = lib.mkEnableOption "the dual-stack Agent and machine TLS listener";
              host = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "Advertised DNS name or IPv4 address covered by the server certificate.";
              };
              port = lib.mkOption {
                type = lib.types.port;
                default = 4665;
                description = "Agent HTTPS and WSS port.";
              };
              certificateFile = credentialOption "Runtime path to the Agent listener PEM server certificate chain.";
              keyFile = credentialOption "Runtime path to the Agent listener PEM private key.";
              caFile = credentialOption "Runtime path to the Agent client certificate authority PEM.";
              openFirewall = lib.mkEnableOption "opening the Agent TLS port in the host firewall";
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = lib.all runtimeCredentialValid (lib.attrValues credentials);
                message = "services.secrethub.databaseUrlFile, secretKeyBaseFile, auditHmacKeyFile and any enabled TLS or historical key files require absolute runtime paths outside the Nix store.";
              }
              {
                assertion = builtins.match "[A-Za-z0-9_.-]{1,64}" cfg.auditHmacKeyId != null;
                message = "services.secrethub.auditHmacKeyId must be a valid audit key ID.";
              }
              {
                assertion = builtins.match "[^[:space:]%]+" cfg.nodeId != null;
                message = "services.secrethub.nodeId must be a nonempty, stable replica ID.";
              }
              {
                assertion = builtins.match "https://[A-Za-z0-9.-]+(:[0-9]+)?/?" cfg.managementOrigin != null;
                message = "services.secrethub.managementOrigin must be a canonical HTTPS origin without a path.";
              }
              {
                assertion = !cfg.openFirewall;
                message = "services.secrethub.openFirewall cannot expose management. Use Caddy with operator mTLS.";
              }
              {
                assertion = cfg.port != endpoint.port && cfg.port > 0 && endpoint.port > 0;
                message = "services.secrethub.port and agentEndpoint.port must be distinct positive ports.";
              }
              {
                assertion = !endpoint.enable || builtins.match "[A-Za-z0-9][A-Za-z0-9.-]*" endpoint.host != null;
                message = "services.secrethub.agentEndpoint.host must advertise a DNS name or IPv4 address.";
              }
              {
                assertion = !endpoint.openFirewall || endpoint.enable;
                message = "services.secrethub.agentEndpoint.openFirewall requires the Agent listener.";
              }
            ];
            networking.firewall.allowedTCPPorts = lib.optional (endpoint.enable && endpoint.openFirewall) endpoint.port;

            # Migration is operator-initiated. A schema mismatch prevents normal startup.
            systemd.services.secrethub-migrate = migrate // {
              description = "Apply pending SecretHub Core migrations";
              before = [ "secrethub.service" ];
              serviceConfig = migrate.serviceConfig // { Type = "oneshot"; };
              script = launch "eval 'SecretHub.Core.Release.migrate()'";
            };
            systemd.services.secrethub = core // {
              description = "SecretHub Core Service";
              wantedBy = lib.optional cfg.autoStart "multi-user.target";
              serviceConfig = core.serviceConfig // {
                Type = "exec";
                Restart = "on-failure";
                RestartSec = 5;
                StateDirectory = "secrethub";
                StateDirectoryMode = "0700";
                WorkingDirectory = "/var/lib/secrethub";
              };
              preStart = launch "eval 'SecretHub.Core.Release.preflight()'";
              script = launch "start";
            };
          };
        };

      # NixOS module for SecretHub Agent
      nixosModules.agent = { config, lib, pkgs, utils, ... }:
        let
          cfg = config.services.secrethub-agent;
          credentialSocketDir = "/run/secrethub-credentials";
          csiDirectory = "/run/secrethub-csi-providers";
          csiGroup = "secrethub-csi-provider";
          csi = cfg.kubernetes;
          csiCredentials = {
            kubernetes-ca = csi.caFile;
            kubernetes-reviewer-cert = csi.reviewerCertFile;
            kubernetes-reviewer-key = csi.reviewerKeyFile;
          };
          runtimeCredential = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
          };
          providersEnabled = cfg.credentialProviders != { };
          httpProvider = provider: builtins.elem provider.field [ "http_basic" "http_proxy" ];
          # Identifiers only: binding IDs, fields and unit names, never values.
          providerConfig = pkgs.writeText "secrethub-credential-providers.json" (builtins.toJSON {
            socket_dir = credentialSocketDir;
            allowed_uids = [ 0 ];
            providers = lib.mapAttrs (_: provider: {
              entry_id = provider.entryId;
              inherit (provider) field units;
            }) cfg.credentialProviders;
          });
          launcherArgs = service:
            lib.concatLists (lib.mapAttrsToList (credential: _:
              let
                exported = lib.filterAttrs (_: name: name == credential) service.environment;
              in
              if exported == { } then [ "--credential" credential ]
              else lib.concatMap (variable: [ "--credential" "${credential}=${variable}" ]) (lib.attrNames exported)
            ) service.credentials);
          sshEnabled = cfg.ssh.lookup.enable || cfg.ssh.signing.enable;
          lookupDir = builtins.dirOf cfg.ssh.lookup.socketPath;
          signingDir = builtins.dirOf cfg.ssh.signing.socketPath;
          socketDirectoryValid = path:
            builtins.match "/run/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*" path != null && builtins.dirOf path != "/run"
            && !(lib.hasInfix "/../" path) && builtins.stringLength path <= 100
            && !(lib.hasPrefix "/run/secrethub-agent/" path);
          sshGroups = lib.optional cfg.ssh.lookup.enable cfg.ssh.lookup.group
            ++ lib.optional cfg.ssh.signing.enable cfg.ssh.signing.group;
          csiSeparateFromSsh = dir:
            dir != csiDirectory && !(lib.hasPrefix "${csiDirectory}/" dir)
            && !(lib.hasPrefix "${dir}/" csiDirectory) && !(lib.hasInfix "/./" dir);
          agentGroups = sshGroups ++ lib.optional csi.enable csiGroup;
          publicHelpers = pkgs.symlinkJoin {
            name = "secrethub-ssh-helpers";
            paths = [
              (pkgs.writeShellScriptBin "secrethub-fetch-ssh-keys" ''
                exec ${cfg.package}/bin/secrethub_agent fetch-ssh-keys --socket ${lib.escapeShellArg cfg.ssh.lookup.socketPath} "$@"
              '')
              (pkgs.writeShellScriptBin "secrethub-fetch-ssh-host-keys" ''
                exec ${cfg.package}/bin/secrethub_agent fetch-ssh-host-keys --socket ${lib.escapeShellArg cfg.ssh.lookup.socketPath} "$@"
              '')
            ];
          };
        in
        {
          options.services.secrethub-agent = {
            enable = lib.mkEnableOption "SecretHub Agent service";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.secrethub-agent;
              defaultText = lib.literalExpression "secrethub.packages.\${system}.secrethub-agent";
              description = "SecretHub Agent package to use.";
            };

            coreUrl = lib.mkOption {
              type = lib.types.str;
              description = ''
                HTTPS URL of Core's Agent listener, shared by machine enrollment
                and runtime WSS. Core supplies runtime connection settings during enrollment.
              '';
              example = "https://core.example.com:4665";
            };

            hostKeyPath = lib.mkOption {
              type = lib.types.str;
              default = "/etc/ssh/ssh_host_rsa_key";
              description = ''
                Absolute runtime path to an existing RSA or ECDSA SSH private
                host key. systemd passes a private credential copy to the Agent.
                Use a quoted string; never put the private key in the Nix store.
                Ed25519 keys are not supported for enrollment.
              '';
            };

            enrollmentCaPath = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "/etc/secrethub/enrollment-ca.pem";
              description = ''
                Optional absolute path to a PEM CA bundle for the enrollment
                HTTPS server. Null uses the normal CA trust store. The runtime
                mTLS CA chain is supplied separately by Core during enrollment.
              '';
            };

            kubernetes = {
              enable = lib.mkEnableOption "SecretHub Kubernetes Secrets Store CSI provider";
              clusterId = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "Operator-assigned UUID of the delegated Kubernetes cluster.";
              };
              nodeName = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "Exact Kubernetes Node name authorized for this host Agent.";
              };
              nodeUid = lib.mkOption {
                type = lib.types.str;
                default = "";
                description = "Exact UID of the delegated Kubernetes Node object.";
              };
              apiUrl = lib.mkOption {
                type = lib.types.str;
                default = "";
                example = "https://kubernetes.example.com:6443";
                description = "Fixed HTTPS origin for TokenReview and live resource verification.";
              };
              audience = lib.mkOption {
                type = lib.types.str;
                default = "secrethub";
                description = "Dedicated service-account token audience, matching the CSIDriver configuration.";
              };
              caFile = runtimeCredential // {
                description = "Absolute runtime path to the Kubernetes API PEM CA bundle, supplied through LoadCredential.";
              };
              reviewerCertFile = runtimeCredential // {
                description = "Absolute runtime path to the dedicated Kubernetes reviewer PEM certificate, supplied through LoadCredential.";
              };
              reviewerKeyFile = runtimeCredential // {
                description = "Absolute runtime path to the dedicated Kubernetes reviewer PEM private key. Use a quoted runtime path outside the Nix store.";
              };
            };

            ssh = {
              lookup = {
                enable = lib.mkEnableOption "public SSH key and known-host lookups";
                socketPath = lib.mkOption { type = lib.types.str; default = "/run/secrethub-ssh/lookup.sock"; };
                group = lib.mkOption { type = lib.types.str; default = "secrethub-ssh-lookup"; };
              };
              signing = {
                enable = lib.mkEnableOption "SSH agent signing";
                socketPath = lib.mkOption { type = lib.types.str; default = "/run/secrethub-ssh-signing/agent.sock"; };
                group = lib.mkOption { type = lib.types.str; default = "secrethub-ssh-signing"; };
              };
              sourceUsers = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                description = "Existing Unix source accounts receiving enabled SSH socket groups. Core policy still authorizes each request.";
              };
            };

            agentId = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Deprecated and ignored; Core assigns the Agent identity during enrollment.";
            };

            cliPackage = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.system}.secrethub-cli;
              defaultText = lib.literalExpression "secrethub.packages.\${system}.secrethub-cli";
              description = "Package providing secrethub, secrethub-exec and the Git/Docker credential helpers.";
            };

            installCli = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Install the CLI and credential helpers on PATH. This does not
                change any Git or Docker configuration; enable helpers per user.
              '';
            };

            credentialProviders = lib.mkOption {
              default = { };
              description = ''
                Agent sockets under ${credentialSocketDir}/NAME.sock. Each has
                a fixed host credential binding authorized by Core on every use.
                The value and username fields serve systemd LoadCredential=.
                The http_basic and http_proxy fields verify requests from Caddy
                and return only a decision. Credential values stay out of Nix.
              '';
              type = lib.types.attrsOf (lib.types.submodule {
                options = {
                  entryId = lib.mkOption {
                    type = lib.types.strMatching "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
                    description = "Credential binding ID (an identifier, not a value).";
                  };
                  field = lib.mkOption {
                    type = lib.types.enum [ "value" "username" "http_basic" "http_proxy" ];
                    default = "value";
                  };
                  units = lib.mkOption {
                    type = lib.types.listOf lib.types.str;
                    default = [ ];
                    description = "Optional unit names allowed to load this credential, checked in addition to the service manager UID.";
                  };
                };
              });
            };

            serviceCredentials = lib.mkOption {
              default = { };
              description = ''
                Services whose main process receives provider credentials.
                Generates LoadCredential= entries and an ExecStart that runs the
                mandatory secrethub-exec launcher, which validates the credential
                files of the main process and replaces itself with `command`.
              '';
              type = lib.types.attrsOf (lib.types.submodule {
                options = {
                  credentials = lib.mkOption {
                    type = lib.types.attrsOf lib.types.str;
                    description = "Credential name in the unit -> credentialProviders name.";
                  };
                  environment = lib.mkOption {
                    type = lib.types.attrsOf lib.types.str;
                    default = { };
                    description = "Environment variable -> credential name, for programs that only read environment variables.";
                  };
                  command = lib.mkOption {
                    type = lib.types.nonEmptyListOf lib.types.str;
                    description = "Exact argv of the service program (no shell).";
                  };
                };
              });
            };

            credentialReadyTimeoutSec = lib.mkOption {
              type = lib.types.ints.between 1 60;
              default = 10;
              description = ''
                Maximum wait for the connected, negotiated Agent runtime and
                initialized provider listeners before a service acquires its
                credentials. A separate oneshot dependency runs on each
                activation; it never fetches secrets or replaces Core authorization.
              '';
            };

            userAgent = {
              enable = lib.mkEnableOption ''
                a per-user Agent (systemd user service) for interactive Git,
                Docker and keyring use. It enrolls with its own generated SSH
                key under the user's state directory and listens on
                $XDG_RUNTIME_DIR/secrethub/agent.sock; it does not use the
                system Agent's socket or host key
              '';
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = builtins.match "https://[^/?#@[:space:]]+(/[^?#[:space:]]*)?" cfg.coreUrl != null;
                message = "services.secrethub-agent.coreUrl must be an HTTPS enrollment URL without credentials, query or fragment.";
              }
              {
                assertion = runtimeCredentialValid cfg.hostKeyPath;
                message = "services.secrethub-agent.hostKeyPath must be an absolute runtime path outside the Nix store.";
              }
              {
                assertion = cfg.enrollmentCaPath == null || lib.hasPrefix "/" cfg.enrollmentCaPath;
                message = "services.secrethub-agent.enrollmentCaPath must be an absolute path.";
              }
              {
                assertion = !csi.enable || (
                  builtins.match "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" csi.clusterId != null
                  && builtins.match "[a-z0-9]([a-z0-9.-]*[a-z0-9])?" csi.nodeName != null
                  && builtins.stringLength csi.nodeName <= 253
                  && builtins.match "[^[:cntrl:]]{1,128}" csi.nodeUid != null
                  && builtins.match "[^[:space:][:cntrl:]]{1,253}" csi.audience != null
                  && builtins.match "https://[^/?#@[:space:]]+/?" csi.apiUrl != null
                );
                message = "services.secrethub-agent.kubernetes requires an exact cluster UUID, Node name and UID, dedicated audience and HTTPS API origin.";
              }
              {
                assertion = !csi.enable || lib.all runtimeCredentialValid (lib.attrValues csiCredentials);
                message = "services.secrethub-agent.kubernetes reviewer credentials and CA must use absolute runtime paths outside the Nix store.";
              }
              {
                assertion = !csi.enable || (
                  !(builtins.elem csiGroup sshGroups)
                  && (!cfg.ssh.lookup.enable || csiSeparateFromSsh lookupDir)
                  && (!cfg.ssh.signing.enable || csiSeparateFromSsh signingDir)
                );
                message = "services.secrethub-agent.kubernetes provider directory and group must be separate from shared SSH sockets and groups.";
              }
              {
                assertion = !cfg.ssh.lookup.enable || socketDirectoryValid cfg.ssh.lookup.socketPath;
                message = "services.secrethub-agent.ssh.lookup.socketPath must use a separate shared directory under /run and fit Linux socket limits.";
              }
              {
                assertion = !cfg.ssh.signing.enable || socketDirectoryValid cfg.ssh.signing.socketPath;
                message = "services.secrethub-agent.ssh.signing.socketPath must use a separate shared directory under /run and fit Linux socket limits.";
              }
              {
                assertion = !(cfg.ssh.lookup.enable && cfg.ssh.signing.enable) || (
                  lookupDir != signingDir
                  && !(lib.hasPrefix "${lookupDir}/" signingDir)
                  && !(lib.hasPrefix "${signingDir}/" lookupDir)
                  && cfg.ssh.lookup.group != cfg.ssh.signing.group
                );
                message = "services.secrethub-agent.ssh lookup and signing directories and groups must differ.";
              }
              {
                assertion = !(builtins.elem "nobody" cfg.ssh.sourceUsers);
                message = "services.secrethub-agent.ssh.sourceUsers must exclude the public helper account nobody.";
              }
              {
                assertion = lib.all (name: builtins.match "[a-zA-Z_][a-zA-Z0-9_-]{0,63}" name != null) sshGroups;
                message = "services.secrethub-agent.ssh groups must be valid static Unix group names.";
              }
              {
                assertion = lib.all (name: builtins.match "[A-Za-z0-9_.-]{1,64}" name != null) (lib.attrNames cfg.credentialProviders);
                message = "services.secrethub-agent.credentialProviders names must match [A-Za-z0-9_.-]{1,64}.";
              }
              {
                assertion = lib.all (provider: !(httpProvider provider) || provider.units == [ ])
                  (lib.attrValues cfg.credentialProviders);
                message = "services.secrethub-agent.credentialProviders cannot apply systemd unit selectors to HTTP authentication sockets.";
              }
              {
                assertion = lib.all (service:
                  lib.all (provider: cfg.credentialProviders ? ${provider} && !(httpProvider cfg.credentialProviders.${provider}))
                    (lib.attrValues service.credentials)
                  && lib.all (credential: service.credentials ? ${credential}) (lib.attrValues service.environment)
                ) (lib.attrValues cfg.serviceCredentials);
                message = "services.secrethub-agent.serviceCredentials must reference configured systemd providers and credentials.";
              }
            ];

            users.groups = lib.genAttrs agentGroups (_: { });
            users.users = lib.mkMerge [
              (lib.genAttrs cfg.ssh.sourceUsers (_: { extraGroups = sshGroups; }))
              (lib.mkIf cfg.ssh.lookup.enable { nobody.extraGroups = [ cfg.ssh.lookup.group ]; })
            ];
            environment.systemPackages = lib.optional cfg.ssh.lookup.enable publicHelpers
              ++ lib.optional (cfg.installCli || cfg.userAgent.enable) cfg.cliPackage;

            environment.sessionVariables = lib.mkIf cfg.userAgent.enable {
              SECRET_HUB_AGENT_SOCKET_PATH = "$XDG_RUNTIME_DIR/secrethub/agent.sock";
            };

            warnings = lib.optional (cfg.agentId != null)
              "services.secrethub-agent.agentId is ignored; remove it because Core assigns the Agent identity.";

            # The upstream driver's hostPath bind mount must survive Agent service stops.
            systemd.tmpfiles.rules = lib.optional csi.enable "d ${csiDirectory} 0770 root ${csiGroup} -";

            systemd.services = {
             secrethub-agent = {
              description = "SecretHub Agent Service";
              after = [ "network-online.target" "sshd-keygen.service" ]
                ++ lib.optional csi.enable "systemd-tmpfiles-setup.service";
              wants = [ "network-online.target" ]
                ++ lib.optional config.services.openssh.enable "sshd-keygen.service";
              wantedBy = [ "multi-user.target" ];
              path = [ pkgs.getent pkgs.coreutils ];

              environment = {
                SECRET_HUB_AGENT_CORE_URL = cfg.coreUrl;
                SECRET_HUB_AGENT_HOST_KEY_PATH = "%d/ssh-host-key";
                SECRET_HUB_AGENT_STATE_DIR = "/var/lib/secrethub-agent";
                SECRET_HUB_AGENT_SOCKET_PATH = "/run/secrethub-agent/agent.sock";
                SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR = "/var/lib/secrethub-agent/client-auth";
                RELEASE_DISTRIBUTION = "none";
                RELEASE_TMP = "/run/secrethub-agent";
                ERL_CRASH_DUMP = "/dev/null";
                LANG = "C.UTF-8";
                SECRET_HUB_AGENT_SSH_LOOKUP_ENABLED = lib.boolToString cfg.ssh.lookup.enable;
                SECRET_HUB_AGENT_SSH_SIGNING_ENABLED = lib.boolToString cfg.ssh.signing.enable;
              } // lib.optionalAttrs cfg.ssh.lookup.enable {
                SECRET_HUB_AGENT_SSH_LOOKUP_SOCKET_PATH = cfg.ssh.lookup.socketPath;
                SECRET_HUB_AGENT_SSH_LOOKUP_SOCKET_GROUP = cfg.ssh.lookup.group;
              } // lib.optionalAttrs cfg.ssh.signing.enable {
                SECRET_HUB_AGENT_SSH_SIGNING_SOCKET_PATH = cfg.ssh.signing.socketPath;
                SECRET_HUB_AGENT_SSH_SIGNING_SOCKET_GROUP = cfg.ssh.signing.group;
              } // lib.optionalAttrs (cfg.enrollmentCaPath != null) {
                SECRET_HUB_AGENT_ENROLLMENT_CA_PATH = "%d/enrollment-ca";
              } // lib.optionalAttrs providersEnabled {
                SECRET_HUB_AGENT_CREDENTIAL_PROVIDERS = toString providerConfig;
              } // lib.optionalAttrs csi.enable {
                SECRET_HUB_AGENT_KUBERNETES_ENABLED = "true";
                SECRET_HUB_AGENT_KUBERNETES_CLUSTER_ID = csi.clusterId;
                SECRET_HUB_AGENT_KUBERNETES_NODE_NAME = csi.nodeName;
                SECRET_HUB_AGENT_KUBERNETES_NODE_UID = csi.nodeUid;
                SECRET_HUB_AGENT_KUBERNETES_API_URL = csi.apiUrl;
                SECRET_HUB_AGENT_KUBERNETES_AUDIENCE = csi.audience;
              };

              serviceConfig = {
                Type = "exec";
                Restart = "on-failure";
                RestartSec = 5;
                DynamicUser = true;
                StateDirectory = "secrethub-agent";
                StateDirectoryMode = "0700";
                SupplementaryGroups = agentGroups;
                # Provider sockets live in their own private directory; PID 1
                # connects as root, so services need no access to it.
                RuntimeDirectory = [ "secrethub-agent" ]
                  ++ lib.optional cfg.ssh.lookup.enable (lib.removePrefix "/run/" lookupDir)
                  ++ lib.optional cfg.ssh.signing.enable (lib.removePrefix "/run/" signingDir)
                  ++ lib.optional providersEnabled (lib.removePrefix "/run/" credentialSocketDir);
                RuntimeDirectoryMode = "0700";
                WorkingDirectory = "/var/lib/secrethub-agent";
                UMask = "0077";
                LimitCORE = 0;
                LoadCredential = [ "ssh-host-key:${cfg.hostKeyPath}" ]
                  ++ lib.optional (cfg.enrollmentCaPath != null) "enrollment-ca:${cfg.enrollmentCaPath}"
                  ++ lib.optionals csi.enable (lib.mapAttrsToList (name: path: "${name}:${toString path}") csiCredentials);
              } // lib.optionalAttrs csi.enable {
                ReadWritePaths = [ csiDirectory ];
              };

              preStart = ''
                install -d -m 0700 "$SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR"
              '';

              script = ''
                # systemd re-applies RuntimeDirectoryMode=0700 and primary group
                # ownership before each Exec* phase, so shared SSH parent
                # directories must be granted group traversal inside ExecStart.
              '' + lib.optionalString cfg.ssh.lookup.enable ''
                chgrp ${lib.escapeShellArg cfg.ssh.lookup.group} ${lib.escapeShellArg lookupDir}
                chmod 0750 ${lib.escapeShellArg lookupDir}
              '' + lib.optionalString cfg.ssh.signing.enable ''
                chgrp ${lib.escapeShellArg cfg.ssh.signing.group} ${lib.escapeShellArg signingDir}
                chmod 0750 ${lib.escapeShellArg signingDir}
              '' + ''
                # mixRelease removes its build-time cookie. Distribution is off,
                # so a fresh process-local cookie needs no persistent secret.
                export RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)"
                exec ${cfg.package}/bin/secrethub_agent start
              '';
             };
            } // lib.optionalAttrs (cfg.serviceCredentials != { }) {
              secrethub-credentials-ready = {
                description = "Wait for SecretHub credential providers";
                requires = [ "secrethub-agent.service" ];
                after = [ "secrethub-agent.service" ];
                path = [ pkgs.coreutils ];
                # Many independent consumers may start in quick succession.
                # This probe has no automatic restart loop to rate-limit.
                unitConfig.StartLimitIntervalSec = 0;
                serviceConfig = {
                  Type = "oneshot";
                  # Do not retain a successful readiness result across starts.
                  RemainAfterExit = false;
                  TimeoutStartSec = cfg.credentialReadyTimeoutSec + 5;
                  ExecStart = utils.escapeSystemdExecArgs [
                    "${cfg.package}/bin/secrethub_agent" "wait-credentials"
                    "--socket" "/run/secrethub-agent/agent.sock"
                    "--timeout-ms" (toString (cfg.credentialReadyTimeoutSec * 1000))
                  ];
                };
              };
            } // lib.mapAttrs (_name: service: {
              after = [ "secrethub-agent.service" "secrethub-credentials-ready.service" ];
              wants = [ "secrethub-agent.service" ];
              requires = [ "secrethub-credentials-ready.service" ];
              serviceConfig = {
                LoadCredential = lib.mapAttrsToList
                  (credential: provider: "${credential}:${credentialSocketDir}/${provider}.sock")
                  service.credentials;
                # The main process validates its own credential copies; an empty
                # credential from a failed acquisition stops it before the target.
                ExecStart = utils.escapeSystemdExecArgs (
                  [ "${cfg.cliPackage}/bin/secrethub-exec" ] ++ launcherArgs service ++ [ "--" ] ++ service.command
                );
              };
            }) cfg.serviceCredentials;

            systemd.user.services.secrethub-agent = lib.mkIf cfg.userAgent.enable {
              description = "SecretHub Agent (user profile)";
              wantedBy = [ "default.target" ];
              path = [ pkgs.getent pkgs.coreutils ];
              environment = {
                SECRET_HUB_AGENT_CORE_URL = cfg.coreUrl;
                SECRET_HUB_AGENT_STATE_DIR = "%S/secrethub-agent";
                SECRET_HUB_AGENT_HOST_KEY_PATH = "%S/secrethub-agent/user-host-key";
                SECRET_HUB_AGENT_SOCKET_PATH = "%t/secrethub/agent.sock";
                SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR = "%S/secrethub-agent/client-auth";
                RELEASE_DISTRIBUTION = "none";
                RELEASE_TMP = "%t/secrethub";
                ERL_CRASH_DUMP = "/dev/null";
                LANG = "C.UTF-8";
              } // lib.optionalAttrs (cfg.enrollmentCaPath != null) {
                SECRET_HUB_AGENT_ENROLLMENT_CA_PATH = cfg.enrollmentCaPath;
              };
              serviceConfig = {
                Type = "exec";
                Restart = "on-failure";
                RestartSec = 5;
                StateDirectory = "secrethub-agent";
                StateDirectoryMode = "0700";
                RuntimeDirectory = "secrethub";
                RuntimeDirectoryMode = "0700";
                UMask = "0077";
                LimitCORE = 0;
              };
              # The per-user enrollment identity is a generated key owned by
              # the user, never the machine's root-only SSH host key.
              preStart = ''
                install -d -m 0700 "$SECRET_HUB_CLIENT_AUTH_BUNDLE_DIR"
                if [ ! -e "$SECRET_HUB_AGENT_HOST_KEY_PATH" ]; then
                  ${pkgs.openssh}/bin/ssh-keygen -q -t ecdsa -b 256 -N "" -f "$SECRET_HUB_AGENT_HOST_KEY_PATH"
                fi
              '';
              script = ''
                export RELEASE_COOKIE="$(head -c 32 /dev/urandom | base64)"
                exec ${cfg.package}/bin/secrethub_agent start
              '';
            };
          };
        };
    };
}
