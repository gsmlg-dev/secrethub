#!/usr/bin/env bash
# One uninterrupted deployment on a dedicated, disposable Linux Docker host.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
hours=${1:-24}
case "$hours" in
  24|48|72) ;;
  *) printf 'Usage: bash scripts/qualification/soak.sh [24|48|72]\n' >&2; exit 2 ;;
esac
for program in git docker python3 openssl ssh-keygen; do
  command -v "$program" >/dev/null || { echo "Missing $program" >&2; exit 1; }
done
docker compose version >/dev/null
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Use Linux amd64' >&2; exit 1; }
[[ $(docker info --format '{{.OSType}}') == linux ]]
[[ -z $(git status --porcelain --untracked-files=normal) ]] || {
  echo 'Use a clean checkout to bind the run to its source revision' >&2; exit 1;
}
# The Docker bind mounts must be local to this host. Disallow remote contexts.
case "${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}" in
  unix://*) ;;
  *) echo 'Use a local Docker daemon' >&2; exit 1 ;;
esac
revision=$(git rev-parse HEAD)
evidence=$(mktemp -d "${SH_EVIDENCE_PARENT:-$HOME}/secrethub-qualification.XXXXXXXX")
printf 'Qualification directory %s\n' "$evidence"
printf '%s\n' "$revision" > "$evidence/revision"
export SH_QUALIFICATION_REPORT="$evidence/observations.jsonl"
export SH_SOAK_SECONDS=$((hours * 3600))
export SH_FLEET_AGENTS=${SH_FLEET_AGENTS:-4}
export SH_FLEET_REQUESTS=${SH_FLEET_REQUESTS:-128}
export SH_FLEET_SECONDS=${SH_FLEET_SECONDS:-60}
unset SH_PHASE3_BASELINE
# The extended run exercises one candidate. CI separately rehearses rollback.
docker build -t secrethub-recovery-tools:local - <<'EOF'
FROM postgres:16-alpine
RUN apk add --no-cache python3 bash
EOF
docker build -f Dockerfile.core-standalone -t secrethub-standalone:local .
python3 -B scripts/deployment/compose_smoke.py
python3 -B scripts/qualification/check_soak.py "$SH_QUALIFICATION_REPORT" "$SH_SOAK_SECONDS"
[[ $(git rev-parse HEAD) == "$revision" && -z $(git status --porcelain --untracked-files=normal) ]]
docker image inspect --format '{{.Id}}' secrethub-core:local secrethub-agent:local \
  secrethub-standalone:local secrethub-recovery-tools:local > "$evidence/images"
printf 'Validated %s continuous hours at %s\n' "$hours" "$revision"
