#!/usr/bin/env bash
# Exercise all backup contracts on a fresh socket-only, private PostgreSQL cluster.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root=$(mktemp -d /tmp/secrethub-prelaunch-backup-XXXXXXXX)
cleanup() {
  if [[ -f "$root/data/postmaster.pid" ]]; then
    pg_ctl -D "$root/data" -m fast -w stop >/dev/null || return 1
  fi
  rm -rf -- "$root"
}
trap cleanup EXIT
export MIX_ENV=test MIX_TEST_PARTITION=_backup
pg_bin=$(dirname "$(command -v pg_ctl)")
export PG_DUMP="$pg_bin/pg_dump" PG_RESTORE="$pg_bin/pg_restore" PSQL="$pg_bin/psql"
export SECRET_HUB_BACKUP_TEST_TEMPLATE=secrethub_test_backup
export SECRET_HUB_BACKUP_TEST_ADMIN_URL="postgresql://secrethub@localhost/postgres?host=$root&port=5432"
export DATABASE_TEST_URL="postgresql://secrethub@localhost/$SECRET_HUB_BACKUP_TEST_TEMPLATE?host=$root&port=5432"
export DATABASE_URL="$DATABASE_TEST_URL"
initdb -D "$root/data" -U secrethub --auth-local=trust --auth-host=reject --encoding=UTF8 --locale=C >/dev/null
pg_ctl -D "$root/data" -l "$root/server.log" -o "-h '' -k $root -p 5432" -w start
createdb -h "$root" -p 5432 -U secrethub "$SECRET_HUB_BACKUP_TEST_TEMPLATE"
mix ecto.migrate -r SecretHub.Core.Repo --quiet
python3 -B scripts/tests/test_backup_restore.py DatabaseRestoreIntegrationTest
