#!/bin/sh
set -eu
preflight=$(dirname "$0")/check_external_pki_release.sh
base=$(mktemp -d)
trap 'rm -rf "$base"' EXIT
export SECRET_HUB_EXTERNAL_PKI_STATE_DIR="$base/state" SECRET_HUB_EXTERNAL_PKI_ENVIRONMENT=lab
mkdir -p "$base/state" "$base/bin" "$base/lib/secrethub_core-1/ebin"
touch "$base/bin/secrethub_core"
chmod +x "$base/bin/secrethub_core"
deny() { if sh "$preflight" "$base" 2>/dev/null; then echo 'unexpected preflight success' >&2; exit 1; fi; }
file="$base/state/issuance-v1"
printf '1 lab 1 staging - false %064d\n' 1 > "$file"
deny
echo 1 > "$base/external-pki-version"
deny
echo guard > "$base/lib/secrethub_core-1/ebin/Elixir.SecretHub.Core.PKI.External.Guard.beam"
sh "$preflight" "$base"
printf '1 lab 7 external_required 5878ed57-c46d-4a0b-9e95-e45e50d8d329 true %064d\n' 9 > "$file"
sh "$preflight" "$base"
SECRET_HUB_EXTERNAL_PKI_ENVIRONMENT=other deny
printf '2 lab 1 staging - false %064d\n' 1 > "$file"
deny
rm "$file"
deny
echo 'external PKI release preflight checks passed'
