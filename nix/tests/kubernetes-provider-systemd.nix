# Exercise the packaged Agent and a root peer that keeps the same provider
# bind mount while systemd restarts and stops the Agent.
{ pkgs, agentModule, agentPackage }:
let
  providerDir = "/run/secrethub-csi-providers";
  peerDir = "/run/secrethub-csi-peer";
  peerRoot = "/run/secrethub-csi-peer-root";
  peerPath = pkgs.lib.makeBinPath [ pkgs.coreutils pkgs.grpcurl pkgs.jq ];
  sourceDir = "/run/secrethub-csi-fixture";
  providerProto = pkgs.writeTextDir "service.proto" (builtins.readFile ../../apps/secrethub_agent/priv/kubernetes/service.proto);
in
pkgs.testers.runNixOSTest {
  name = "secrethub-kubernetes-provider-systemd";

  nodes.machine = { pkgs, ... }: {
    imports = [ agentModule ];
    systemd.coredump.enable = false;
    environment.systemPackages = [ pkgs.grpcurl pkgs.jq pkgs.openssh pkgs.python3 pkgs.shadow ];
    users.users.outsider = { isNormalUser = true; };

    services.secrethub-agent = {
      enable = true;
      package = agentPackage;
      coreUrl = "https://127.0.0.1:4665";
      hostKeyPath = "${sourceDir}/host-rsa";
      ssh.lookup.enable = true;
      ssh.signing.enable = true;
      kubernetes = {
        enable = true;
        clusterId = "92fbf0b0-bf6e-431b-86fc-19a9e0b5f6d1";
        nodeName = "vm-node";
        nodeUid = "test-node-uid";
        apiUrl = "https://127.0.0.1:6443";
        caFile = "${sourceDir}/reviewer-ca.pem";
        reviewerCertFile = "${sourceDir}/reviewer-cert.pem";
        reviewerKeyFile = "${sourceDir}/reviewer-key.pem";
      };
    };

    systemd.services.secrethub-agent.environment.ERL_FLAGS = "+S 2:2";
    systemd.services.secrethub-csi-fixture = {
      before = [ "secrethub-agent.service" ];
      requiredBy = [ "secrethub-agent.service" ];
      path = [ pkgs.openssh pkgs.openssl ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; UMask = "0077"; };
      script = ''
        install -d -m 0700 ${sourceDir}
        ssh-keygen -q -t rsa -b 2048 -N "" -f ${sourceDir}/host-rsa
        openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 2 \
          -subj /CN=TestKubernetesCA -keyout ${sourceDir}/ca-key.pem -out ${sourceDir}/reviewer-ca.pem
        openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
          -subj /CN=TestReviewer -keyout ${sourceDir}/reviewer-key.pem -out ${sourceDir}/reviewer.csr
        openssl x509 -req -days 2 -in ${sourceDir}/reviewer.csr \
          -CA ${sourceDir}/reviewer-ca.pem -CAkey ${sourceDir}/ca-key.pem -out ${sourceDir}/reviewer-cert.pem
      '';
    };

    # Keep this peer alive across all Agent lifecycle phases. Like the CSI
    # driver container it reaches the mounted directory as root; the Agent's
    # regular control, state and SSH sockets are outside the exposed directory.
    systemd.services.secrethub-csi-peer = {
      after = [ "systemd-tmpfiles-setup.service" ];
      serviceConfig = {
        Type = "exec";
        RootDirectory = peerRoot;
        BindReadOnlyPaths = [ "/nix/store" "${providerDir}:${peerDir}" ];
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
      };
    };
  };

  testScript = ''
    import shlex

    service = "secrethub-agent.service"
    directory = "${providerDir}"
    socket = directory + "/secrethub.sock"
    marker = "/var/lib/secrethub-agent/csi-lifecycle-marker"
    version_request = "grpcurl -max-time 2 -plaintext -import-path ${providerProto} -proto service.proto -d '{\"version\":\"v1alpha1\"}' unix:${peerDir}/secrethub.sock v1alpha1.CSIDriverProvider/Version"

    def main_pid(unit):
        pid = machine.succeed(f"systemctl show -p MainPID --value {unit}").strip()
        assert int(pid) > 0
        return pid

    def owner(service_pid):
        return machine.succeed(f"awk '/^Uid:/ {{print $2}}' /proc/{service_pid}/status").strip()

    def peer_command(command):
        return f"nsenter -t {peer_pid} -m -r -w -- ${pkgs.bash}/bin/bash -c {shlex.quote('export PATH=${peerPath}; ' + command)}"

    def check_peer_directory():
        assert peer_pid == main_pid("secrethub-csi-peer.service")
        assert machine.succeed(f"stat -c '%d:%i' {directory}").strip() == parent_identity
        seen = machine.succeed(peer_command("stat -c '%d:%i' ${peerDir}")).strip()
        assert seen == parent_identity, (seen, parent_identity)
        print(f"CSI directory device:inode host={parent_identity} peer={seen}")

    def check_running():
        machine.wait_for_file(socket)
        machine.wait_for_file("/run/secrethub-agent/agent.sock")
        machine.wait_for_file("/run/secrethub-ssh/lookup.sock")
        machine.wait_for_file("/run/secrethub-ssh-signing/agent.sock")
        pid = main_pid(service)
        uid = owner(pid)
        assert uid != "0"
        machine.wait_until_succeeds(f'test -S {socket} && test "$(stat -c "%a %u" {socket})" = "600 {uid}"', timeout=30)
        machine.succeed(f'test "$(stat -c "%a %u %G" {directory})" = "770 0 secrethub-csi-provider"')
        machine.succeed('test "$(stat -c %a /run/secrethub-agent)" = 700')
        machine.succeed('test "$(stat -c %a /run/secrethub-agent/agent.sock)" = 600')
        machine.succeed('test "$(stat -L -c %a /var/lib/secrethub-agent)" = 700')
        machine.succeed('test "$(stat -c "%a %G" /run/secrethub-ssh)" = "750 secrethub-ssh-lookup"')
        machine.succeed('test "$(stat -c "%a %G" /run/secrethub-ssh-signing)" = "750 secrethub-ssh-signing"')
        machine.fail(f"su -s /bin/sh outsider -c 'test -x {directory}'")
        machine.fail("su -s /bin/sh nobody -c 'test -x /run/secrethub-ssh-signing'")
        machine.fail("su -s /bin/sh nobody -c 'test -x /run/secrethub-agent'")
        machine.fail(peer_command("test -S /run/secrethub-agent/agent.sock || test -S ${peerDir}/agent.sock"))
        machine.fail(peer_command("test -S /run/secrethub-ssh/lookup.sock || test -S /run/secrethub-ssh-signing/agent.sock"))
        check_peer_directory()
        machine.wait_until_succeeds(peer_command(version_request + " | jq -e '.runtimeName == \"secrethub\" and .version == \"v1alpha1\" and (.runtimeVersion | test(\"^[0-9]+[.][0-9]+[.][0-9]+\"))'"), timeout=15)
        return pid, uid

    machine.wait_for_unit(service)
    machine.wait_for_file(socket)
    machine.succeed("install -d -m 0755 ${peerRoot}")
    machine.succeed("systemctl start secrethub-csi-peer.service")
    peer_pid = main_pid("secrethub-csi-peer.service")
    parent_identity = machine.succeed(f"stat -c '%d:%i' {directory}").strip()

    with subtest("loaded reviewer files are visible to the actual DynamicUser and isolated from host users"):
        pid, uid = check_running()
        gid = machine.succeed(f"awk '/^Gid:/ {{print $2}}' /proc/{pid}/status").strip()
        credential_path = "/run/credentials/secrethub-agent.service"
        machine.succeed(f"nsenter -t {pid} -m -- cmp -s ${sourceDir}/reviewer-key.pem {credential_path}/kubernetes-reviewer-key")
        for name in ["kubernetes-ca", "kubernetes-reviewer-cert", "kubernetes-reviewer-key"]:
            machine.succeed(f"nsenter -t {pid} -m -- setpriv --reuid={uid} --regid={gid} --clear-groups test -r {credential_path}/{name}")
            machine.fail(f"nsenter -t {pid} -m -- su -s /bin/sh outsider -c 'test -r {credential_path}/{name}'")
        machine.succeed(f"nsenter -t {pid} -m -- setpriv --reuid={uid} --regid={gid} --clear-groups touch {marker}")
        machine.succeed(f"test \"$(systemctl show -p LimitCORE --value {service})\" = 0")
        machine.succeed("test \"$(wc -l < /proc/swaps)\" = 1")
        machine.succeed("getent group secrethub-csi-provider | grep -E ':$'")

    with subtest("service restart reconnects through the peer's existing bind mount"):
        machine.succeed(f"systemctl restart {service}")
        restarted_pid, _ = check_running()
        assert restarted_pid != pid
        machine.succeed(f"test -f {marker}")

    with subtest("stop/start replaces a stale socket after the previous DynamicUser UID is reserved"):
        _, previous_uid = check_running()
        machine.succeed(f"systemctl stop {service}")
        check_peer_directory()
        machine.fail(peer_command(version_request))
        machine.fail("test -d /run/secrethub-agent")
        machine.succeed(f"useradd -r -M -g users -u {previous_uid} previous-agent-uid")
        stale = "import os,socket; fd=socket.socket(socket.AF_UNIX); fd.bind('" + socket + "'); os.chown('" + socket + "'," + previous_uid + ",0); os.chmod('" + socket + "',0o600)"
        machine.succeed(f"rm -f {socket}; python3 -c {shlex.quote(stale)}")
        machine.succeed(f"systemctl start {service}")
        new_pid, new_uid = check_running()
        assert new_uid != previous_uid, (new_uid, previous_uid)
        print(f"CSI socket owner changed from UID {previous_uid} to {new_uid}")
        machine.succeed(f"test -f {marker}")
        machine.succeed(f'test "$(nsenter -t {new_pid} -m -- stat -c %u {marker})" = "{new_uid}"')
  '';
}
