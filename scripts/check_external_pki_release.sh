#!/bin/sh
# Install outside the replaceable release. Run as Core's service user before
# each launch, including rollback. Only the initial legacy bootstrap may run
# without a witness. The running Core compares the entire witness to PostgreSQL.
set -eu
fail() { printf '%s\n' "External PKI preflight failed: $1" >&2; exit 1; }
[ "$#" = 1 ] || fail 'expected an absolute path to the Core release'
case "$1" in /*) ;; *) fail 'invalid release directory' ;; esac
dir=${SECRET_HUB_EXTERNAL_PKI_STATE_DIR:-}
env_id=${SECRET_HUB_EXTERNAL_PKI_ENVIRONMENT:-}
case "$dir" in /*) ;; *) fail 'invalid state directory' ;; esac
[ -d "$dir" ] && [ -r "$dir" ] && [ -w "$dir" ] && [ -x "$dir" ] || fail 'state directory unavailable'
[ -x "$1/bin/secrethub_core" ] || fail 'missing Core release'
[ "$(cat "$1/external-pki-version" 2>/dev/null)" = 1 ] || fail 'release does not support policy v1'
set -- "$1"/lib/secrethub_core-*/ebin/Elixir.SecretHub.Core.PKI.External.Guard.beam
[ "$#" = 1 ] && [ -s "$1" ] || fail 'missing or ambiguous policy guard'
marker="$dir/issuance-v1"
[ -f "$marker" ] && [ ! -L "$marker" ] || fail 'independent state missing'
IFS=' ' read -r version environment revision mode active halted checkpoint extra < "$marker" || fail 'unreadable witness'
[ "$version" = 1 ] && [ -n "$env_id" ] && [ "$environment" = "$env_id" ] && [ -z "$extra" ] || fail 'wrong policy version or environment'
case "$revision" in ''|0*|*[!0-9]*) fail 'invalid revision' ;; esac
case "$mode:$active" in staging:-) ;; external_required:????????-????-????-????-????????????) ;; *) fail 'invalid issuer mode' ;; esac
case "$halted" in true|false) ;; *) fail 'invalid halt state' ;; esac
[ "${#checkpoint}" = 64 ] || fail 'invalid checkpoint length'
case "$checkpoint" in *[!0-9a-f]*) fail 'invalid checkpoint' ;; esac
