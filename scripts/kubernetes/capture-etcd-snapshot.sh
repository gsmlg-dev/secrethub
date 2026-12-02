#!/usr/bin/env bash
set -euo pipefail

# The qualification runner supplies a dedicated private tmpfs directory. Only
# the final etcdctl range JSON is sent to stdout, into the runner's pipe.
snapshot_directory=${1:?provide a temporary directory for the runner}
: "${SECRET_HUB_CSI_ETCD_ENDPOINT:?select the disposable k0s etcd endpoint}"
: "${SECRET_HUB_CSI_ETCD_CA:?select its etcd CA certificate}"
: "${SECRET_HUB_CSI_ETCD_CERT:?select its operator etcd client certificate}"
: "${SECRET_HUB_CSI_ETCD_KEY:?select its operator etcd client key}"

if [[ $(stat -f -c %T "$snapshot_directory") != tmpfs || ! -O $snapshot_directory ]]; then
  printf '%s\n' 'The snapshot directory must be owner-controlled tmpfs.' >&2
  exit 2
fi

unset ETCDCTL_ENDPOINTS ETCDCTL_CACERT ETCDCTL_CERT ETCDCTL_KEY ETCDCTL_USER ETCDCTL_PASSWORD
umask 077
snapshot="$snapshot_directory/snapshot.db"
snapshot_pid=
container_directory=
container_tools=
container=${SECRET_HUB_CSI_ETCD_CONTAINER:-}

cleanup() {
  if [[ -n $snapshot_pid ]]; then
    kill "$snapshot_pid" 2>/dev/null || true
    wait "$snapshot_pid" 2>/dev/null || true
  fi
  if [[ -n $container_directory ]]; then
    docker exec "$container" rm -- "$container_directory/snapshot.db" \
      "$container_directory/snapshot.db.part" 2>/dev/null || true
    docker exec "$container" rmdir -- "$container_directory" 2>/dev/null || true
  fi
  if [[ -n $container_tools ]]; then
    docker exec "$container" rm -- "$container_tools/etcdctl" 2>/dev/null || true
    docker exec "$container" rmdir -- "$container_tools" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

live_options=(
  "--endpoints=$SECRET_HUB_CSI_ETCD_ENDPOINT" "--cacert=$SECRET_HUB_CSI_ETCD_CA"
  "--cert=$SECRET_HUB_CSI_ETCD_CERT" "--key=$SECRET_HUB_CSI_ETCD_KEY"
  --command-timeout=30s
)

if [[ -n $container ]]; then
  docker exec "$container" sh -ec 'test "$(stat -f -c %T /dev/shm)" = tmpfs'
  container_directory=$(docker exec "$container" mktemp -d /dev/shm/secrethub-csi-etcd.XXXXXX)
  container_tools=$(docker exec "$container" mktemp -d /tmp/secrethub-csi-etcd-tools.XXXXXX)
  docker exec -i "$container" sh -ec 'umask 077; cat > "$1/etcdctl"; chmod 700 "$1/etcdctl"' \
    sh "$container_tools" < "$(command -v etcdctl)"
  docker exec "$container" "$container_tools/etcdctl" "${live_options[@]}" \
    snapshot save "$container_directory/snapshot.db" >&2
  docker exec "$container" cat "$container_directory/snapshot.db" > "$snapshot"
else
  etcdctl "${live_options[@]}" snapshot save "$snapshot" >&2
fi

read -r client_port peer_port < <(python3 - <<'PY'
import socket
with socket.socket() as client, socket.socket() as peer:
    client.bind(('127.0.0.1', 0))
    peer.bind(('127.0.0.1', 0))
    print(client.getsockname()[1], peer.getsockname()[1])
PY
)

name="csi-offline-snapshot"
client="http://127.0.0.1:$client_port"
peer="http://127.0.0.1:$peer_port"
cluster="$name=$peer"
data="$snapshot_directory/restore"

timeout 30s etcdutl snapshot restore "$snapshot" --name="$name" --data-dir="$data" \
  --initial-cluster="$cluster" --initial-advertise-peer-urls="$peer" \
  --initial-cluster-token="$name" >&2

etcd --name="$name" --data-dir="$data" --listen-client-urls="$client" \
  --advertise-client-urls="$client" --listen-peer-urls="$peer" \
  --initial-advertise-peer-urls="$peer" --initial-cluster="$cluster" \
  --initial-cluster-token="$name" >"$snapshot_directory/restore.log" 2>&1 &
snapshot_pid=$!

ready=false
for ((tries = 0; tries < 15; tries++)); do
  if etcdctl --endpoints="$client" --command-timeout=1s endpoint health >/dev/null 2>&1; then
    ready=true
    break
  fi
  kill -0 "$snapshot_pid"
  sleep 1
done
if [[ $ready != true ]]; then
  printf '%s\n' 'Restored etcd snapshot did not become ready.' >&2
  exit 1
fi

etcdctl --endpoints="$client" --command-timeout=25s --write-out=json \
  get "${SECRET_HUB_CSI_ETCD_PREFIX:-/registry/}" --prefix
