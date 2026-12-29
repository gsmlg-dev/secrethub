#!/usr/bin/env bash
# Local, single-host release exercise. Never initializes or unseals a Vault.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export SH_DIR="${SECRETHUB_COMPOSE_DIR:-$PWD/.secrethub-compose}"
export SH_FILE_GID
SH_FILE_GID=$(id -g)
[[ $SH_DIR = /* ]] || { echo "Use an absolute SECRETHUB_COMPOSE_DIR" >&2; exit 1; }

if [[ ${1:-} == init ]]; then
  # A second init must never replace a key for an existing database.
  mkdir -m 700 -- "$SH_DIR"
  cd "$SH_DIR"
  openssl rand -hex 32 > postgres-password
  printf 'postgresql://secrethub:%s@postgres:5432/secrethub\n' "$(cat postgres-password)" > database-url
  openssl rand -hex 48 > key-base
  openssl rand -base64 32 > audit-key
  ssh-keygen -q -t ecdsa -b 256 -m PEM -N '' -f agent-host-key
  for role in server client; do
    openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=Local management $role CA" -days 365 -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$role-ca.key" -out "$role-ca.crt"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -subj "/CN=local-$role" -keyout "$role.key" -out "$role.csr"
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=%sAuth\n' "$role" > extensions
    if [[ $role == server ]]; then echo 'subjectAltName=DNS:localhost' >> extensions; fi
    openssl x509 -req -in "$role.csr" -CA "$role-ca.crt" -CAkey "$role-ca.key" \
      -CAcreateserial -days 90 -extfile extensions -out "$role.crt"
    rm -- extensions "$role.csr" "$role-ca.srl"
  done
  # Compose file secrets are bind mounts on Linux. Only the individual files
  # are mounted. The host directory stays 0700, including for PostgreSQL.
  chmod 440 agent-host-key database-url key-base audit-key server.crt server.key client-ca.crt
  chmod 444 postgres-password
  echo "Local material created. Keep this directory private and retain it with the data volumes."
  exit
fi

[[ -d $SH_DIR ]] || { echo "Run ./docker-dev.sh init once or restore your original material" >&2; exit 1; }
files=(-f docker-compose.yml)
if [[ -d $SH_DIR/runtime ]]; then files+=(-f docker-compose.agent.yml); fi
compose() { docker compose "${files[@]}" "$@"; }
case "${1:-}" in
  up)
    compose build
    # A container sharing another container's namespace must be recreated too.
    compose rm --stop --force caddy
    compose up -d --wait --wait-timeout 180
    ;;
  enable-agent)
    python3 -B scripts/deployment/issue_runtime.py
    echo "Run ./docker-dev.sh up and unseal again after the Core restarts."
    ssh-keygen -lf "$SH_DIR/agent-host-key.pub" -E sha256
    ;;
  down) compose down ;;
  compose) shift; compose "$@" ;;
  *) echo "Usage: $0 init|up|enable-agent|down|compose [args...]" >&2; exit 2 ;;
esac
