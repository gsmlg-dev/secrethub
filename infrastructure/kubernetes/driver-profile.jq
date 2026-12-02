def objects($kind): map(select(.kind == $kind));
def secret_rule:
  any(.apiGroups[]?; . == "" or . == "*")
  and any(.resources[]?; . == "secrets" or . == "*" or startswith("secrets/"));

def driver_matches:
  .metadata.name == "secrethub-csi-driver"
  and .metadata.namespace == "secrethub-csi-system"
  and .metadata.labels["helm.sh/chart"] == "secrets-store-csi-driver-1.6.2"
  and (.spec.template.spec | (
    .serviceAccountName == "secrets-store-csi-driver"
    and (.nodeSelector == {"kubernetes.io/os": "linux", "secrethub.dev/csi-node": "true"})
    and ((.volumes | map({key: .name, value: .hostPath.path}) | from_entries)
      == {"mountpoint-dir": ($kubelet_root + "/pods"),
          "registration-dir": ($kubelet_root + "/plugins_registry/"),
          "plugin-dir": ($kubelet_root + "/plugins/csi-secrets-store/"),
          "providers-dir": "/run/secrethub-csi-providers"})
    and any(.containers[]; .name == "secrets-store"
      and .image == "registry.k8s.io/csi-secrets-store/driver:v1.6.2"
      and .securityContext.privileged == true
      and any(.volumeMounts[]; .name == "providers-dir"
        and .mountPath == "/run/secrethub-csi-providers")
      and (.args | index("--provider-volume=/run/secrethub-csi-providers")) != null
      and (.args | index("--additional-provider-volume-paths=")) != null
      and ([.args[] | select(startswith("--enable-secret-rotation"))] == ["--enable-secret-rotation=true"])
      and ([.args[] | select(startswith("--rotation-poll-interval"))] == ["--rotation-poll-interval=0s"])
      and (.args | index("--max-call-recv-msg-size=1048576")) != null)
    and any(.containers[]; .name == "node-driver-registrar"
      and .image == "registry.k8s.io/sig-storage/csi-node-driver-registrar:v2.16.0"
      and (.args | index("--kubelet-registration-path=" + $kubelet_root
        + "/plugins/csi-secrets-store/csi.sock")) != null)
    and any(.containers[]; .name == "liveness-probe"
      and .image == "registry.k8s.io/sig-storage/livenessprobe:v2.18.0")
  ));

(objects("DaemonSet") | length == 1 and (.[0] | driver_matches))
and (objects("CSIDriver") | length == 1 and (.[0] |
  .metadata.name == "secrets-store.csi.k8s.io"
  and .spec.podInfoOnMount == true
  and .spec.requiresRepublish == true
  and .spec.tokenRequests == [{"audience": "secrethub", "expirationSeconds": 600}]
))
and any(objects("ServiceAccount")[];
  .metadata.namespace == "secrethub-csi-system" and .metadata.name == "secrets-store-csi-driver")
and any(objects("ClusterRole")[]; .metadata.name == "secretproviderclasses-role")
and (objects("Secret") | length == 0)
and all(.[] | select(.kind == "Role" or .kind == "ClusterRole") | .rules[]?; secret_rule | not)
