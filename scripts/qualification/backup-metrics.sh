#!/usr/bin/env bash
# Run as the backup owner. Only numeric gauges go into the textfile directory.
set -euo pipefail
umask 077
[[ $# == 2 && -d $2 ]] || { echo 'Usage: bash backup-metrics.sh BACKUP_DIR TEXTFILE_DIR' >&2; exit 2; }
script=$(cd "$(dirname "$0")/.." && pwd)
temporary=$(mktemp "$2/.secrethub.XXXXXXXX")
trap 'rm -f -- "$temporary"' EXIT
result=0
python3 -B "$script/database-backup.py" metrics "$1" >"$temporary" || result=$?
# The checker returns 1 with a complete negative report for an invalid backup.
# Retain the last timestamp on execution errors so stale checks can alert.
grep -Eq '^secrethub_backup_archive_valid [01]$' "$temporary" || exit 1
chmod 0644 "$temporary"
mv -fT -- "$temporary" "$2/secrethub.prom"
exit "$result"
