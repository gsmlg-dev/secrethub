#!/usr/bin/env python3
"""Fail-closed SecretHub database backups. Python 3 standard library only."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit
import uuid


class BackupError(Exception):
    pass


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "ERROR: Unsupported arguments; see --help (values redacted)\n")


INVENTORY_SQL = """
SELECT json_build_object(
  'database', current_database(),
  'server_version_num', current_setting('server_version_num')::integer,
  'migration_versions', COALESCE((SELECT json_agg(version ORDER BY version) FROM schema_migrations), '[]'::json),
  'vault', COALESCE((SELECT json_agg(json_build_object('id', id, 'envelope_version', envelope_version, 'share_version', share_version, 'share_set_id', encode(share_set_id, 'hex'), 'threshold', threshold, 'total_shares', total_shares) ORDER BY id) FROM vault_config), '[]'::json),
  'extensions', COALESCE((SELECT json_agg(json_build_object('name', extname, 'version', extversion) ORDER BY extname) FROM pg_extension), '[]'::json),
  'required_roles', COALESCE((SELECT json_agg(role ORDER BY role) FROM (
    SELECT DISTINCT pg_get_userbyid(c.relowner) AS role FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'
    UNION SELECT current_user
  ) roles), '[]'::json),
  'pki_authorities', COALESCE((SELECT json_agg(json_build_object('id', a.id, 'generation', a.current_generation, 'crl_number', a.current_crl_number, 'crl_sha256', c.crl_der_sha256, 'revoked_count', c.revoked_count, 'crl_next_update', c.next_update) ORDER BY a.id) FROM client_auth_authorities a LEFT JOIN client_auth_crls c ON c.id = a.current_crl_id), '[]'::json),
  'audit_signature_versions', COALESCE((SELECT json_agg(signature_version ORDER BY signature_version) FROM (SELECT DISTINCT signature_version FROM audit_logs) signatures), '[]'::json),
  'audit_signing_key_ids', COALESCE((SELECT json_agg(signing_key_id ORDER BY signing_key_id) FROM (SELECT DISTINCT signing_key_id FROM audit_logs WHERE signing_key_id IS NOT NULL) keys), '[]'::json)
);
"""

EMPTY_TARGET_SQL = """
SET LOCAL search_path = pg_catalog;
SELECT pg_advisory_xact_lock(hashtext('SecretHub empty-target restore'));
DO $restore_guard$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_largeobject_metadata)
     OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public', 'pg_catalog', 'information_schema') AND nspname !~ '^pg_(toast|temp)')
     OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'))
     OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)'
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'))
     OR EXISTS (SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
       WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp)' AND t.typtype IN ('e', 'd', 'c', 'r')
       AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e'))
  THEN RAISE EXCEPTION 'Restore target must be empty'; END IF;
  IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid())
  THEN RAISE EXCEPTION 'Restore target has other clients'; END IF;
END $restore_guard$;
"""

EXTERNAL_MATERIAL = ["unseal_shares", "audit_verification_keys_and_key_ids", "deployment_configuration", "listener_material", "agent_identity", "agent_consumer_monotonic_trust_state", "authoritative_revocation_evidence"]
REMAINING_ACCEPTANCE = ["manual_unseal", "pre_backup_static_secret_read", "historical_audit_signature_verification", "pki_key_and_revocation_verification", "agent_consumer_identity_and_watermark_reconciliation"]
RECOVERY_FIELDS = ("migration_versions", "vault", "extensions", "audit_signature_versions", "audit_signing_key_ids", "pki_authorities")
MAX_MANIFEST_BYTES = 1024 * 1024


def now():
    return datetime.now(timezone.utc).isoformat()


def tool_environment():
    # Never hand storage tools a database URL, or let a libpq service redirect
    # an explicit restore target. The selected client gets only its own PG* inputs.
    blocked = {"DATABASE_URL", "RESTORE_DATABASE_URL", "DATABASE_URL_FILE", "RESTORE_DATABASE_URL_FILE",
               "SECRET_HUB_BACKUP_TEST_ADMIN_URL", "SECRET_KEY_BASE", "AUDIT_HMAC_KEY", "AUDIT_HMAC_VERIFICATION_KEYS"}
    return {name: value for name, value in os.environ.items() if name not in blocked and not name.startswith("PG")}


def execute(args, env=None, *, discard=False):
    # Never forward tool diagnostics: PostgreSQL errors can include credentials or COPY values.
    try:
        result = subprocess.run(args, env=tool_environment() if env is None else env,
                                stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL if discard else subprocess.PIPE,
                                text=True, timeout=3600)
    except (OSError, subprocess.SubprocessError):
        raise BackupError("Required database/storage tool failed or is unavailable") from None
    if result.returncode:
        raise BackupError("Database/storage operation failed; no sensitive tool diagnostics emitted")
    return result.stdout


def connection_url(name, override=None):
    path = os.environ.get(name + "_FILE")
    direct = os.environ.get(name)
    if path is None:
        return direct if override is None else override
    if direct is not None or override is not None:
        raise BackupError("Conflicting direct and file database inputs")
    # Like RuntimeSecrets, allow a mounted secret with one trailing newline.
    if os.path.realpath(path).startswith("/nix/store/"):
        raise BackupError("Database credential files must be runtime inputs")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise BackupError("Database credential input must be a regular file")
        data = source.read(4097)
    if len(data) > 4096:
        raise BackupError("Database credential input too large")
    return data.decode("utf-8").rstrip("\r\n")


def db_environment(url):
    if not url:
        raise BackupError("An explicit database URL is required")
    try:
        if any(c in url for c in ("\n", "\r", "\0")):
            raise ValueError()
        parsed = urlsplit(url)
        query = parse_qs(parsed.query, strict_parsing=True, keep_blank_values=True)
        if (parsed.scheme not in ("postgres", "postgresql") or not parsed.path.startswith("/")
                or not parsed.path.strip("/") or parsed.fragment or "dbname" in query):
            raise ValueError()
        mapping = {"host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "password": "PGPASSWORD", "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "sslcrl": "PGSSLCRL", "sslcrldir": "PGSSLCRLDIR", "channel_binding": "PGCHANNELBINDING", "connect_timeout": "PGCONNECT_TIMEOUT", "options": "PGOPTIONS"}
        if "socket_dir" in query:
            if "host" in query or not query["socket_dir"][0].startswith("/"):
                raise ValueError()
            query["host"] = query.pop("socket_dir")
        if set(query) - set(mapping) or any(len(value) != 1 or not value[0] for value in query.values()):
            raise ValueError()
        env = {key: value for key, value in tool_environment().items() if not key.startswith("AWS_")}
        if "PGPASSFILE" in os.environ:
            env["PGPASSFILE"] = os.environ["PGPASSFILE"]
        env.update(PGDATABASE=unquote(parsed.path[1:]), PGCONNECT_TIMEOUT="10", PGAPPNAME="secrethub-backup-restore")
        if parsed.hostname:
            env["PGHOST"] = parsed.hostname
        if parsed.port:
            env["PGPORT"] = str(parsed.port)
        if parsed.username:
            env["PGUSER"] = unquote(parsed.username)
        if parsed.password:
            env["PGPASSWORD"] = unquote(parsed.password)
        for key, value in query.items():
            env[mapping[key]] = value[0]
        return env
    except (ValueError, TypeError):
        raise BackupError("Invalid or unsupported database URL; use documented libpq parameters") from None


def tool(name):
    return os.environ.get({"pg_dump": "PG_DUMP", "pg_restore": "PG_RESTORE", "psql": "PSQL"}[name], name)


def client_major(name):
    version = execute([tool(name), "--version"])
    match = re.search(r"PostgreSQL\)?\s+(\d+)\.", version)
    if not match:
        raise BackupError("Cannot establish PostgreSQL client version")
    return int(match.group(1))


def inventory(env):
    try:
        return json.loads(execute([tool("psql"), "--no-password", "--no-psqlrc", "-qAt", "--set=ON_ERROR_STOP=1", "-c", INVENTORY_SQL], env))
    except json.JSONDecodeError:
        raise BackupError("Cannot establish database recovery inventory") from None


def checksum(path, copy_to=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise BackupError("Invalid archive input")
        digest = hashlib.sha256()
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
            if copy_to is not None:
                copy_to.write(chunk)
        return digest.hexdigest()


def write_json(path, value):
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        with temporary.open("x") as file:
            json.dump(value, file, indent=2, sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def reference(name):
    value = os.environ.get(name, "")
    if not value or len(value) > 512 or any(c in value for c in ("\n", "\r", "secrethub-share-", "PRIVATE KEY")):
        raise BackupError("Nonsecret deployment and external recovery inventory references are required")
    if "://" in value and ("@" in urlsplit(value).netloc or urlsplit(value).query):
        raise BackupError("Recovery references must not contain credentials")
    return value


def last_restore(directory):
    path = Path(os.environ.get("BACKUP_LAST_RESTORE_REPORT", str(directory / "latest-restore.json")))
    if not path.exists():
        return None
    try:
        report = json.loads(path.read_text())
        if report["status"] != "database_restored":
            raise ValueError()
        return {key: report[key] for key in ("status", "finished_at", "duration_seconds", "backup_sha256", "remaining_acceptance")}
    except (ValueError, KeyError, OSError):
        raise BackupError("Last restore report is invalid; no restore success assumed") from None


def backup():
    directory = Path(os.environ.get("BACKUP_DIR", "/var/backups/secrethub"))
    env = db_environment(connection_url("DATABASE_URL"))
    deployment = {"reference": reference("BACKUP_DEPLOYMENT_REF"), "artifact_digest": reference("BACKUP_ARTIFACT_DIGEST")}
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", deployment["artifact_digest"]):
        raise BackupError("Exact sha256 artifact digest is required")
    recovery_ref = reference("BACKUP_RECOVERY_INVENTORY_REF")
    before = inventory(env)
    major = before["server_version_num"] // 10000
    if any(client_major(name) != major for name in ("pg_dump", "pg_restore", "psql")):
        raise BackupError("Backup clients must match the source server major")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    started = now()
    name = "secrethub-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix=".backup-", dir=directory) as scratch:
        pending = Path(scratch) / (name + ".dump")
        execute([tool("pg_dump"), "--no-password", "--format=custom", "--no-owner", "--no-privileges", "--file=" + str(pending)], env, discard=True)
        after = inventory(env)
        if before != after:
            raise BackupError("Recovery inventory changed during backup; retry after stabilizing migrations and security state")
        # Read all archive blocks before publication. --list alone only reads
        # the table of contents and can succeed on a truncated custom dump.
        execute([tool("pg_restore"), "--exit-on-error", "--format=custom", "--file=" + os.devnull, str(pending.absolute())], discard=True)
        manifest = {"manifest_version": 1, "kind": "secrethub-database-backup", "started_at": started, "finished_at": now(), "deployment": deployment, "inventory": before,
                    "dump": {"file": pending.name, "format": "custom", "sha256": checksum(pending), "size_bytes": pending.stat().st_size, "client_major": major},
                    "external_recovery": {"inventory_ref": recovery_ref, "material_included": False, "required": EXTERNAL_MATERIAL}, "last_successful_restore": last_restore(directory)}
        destination = directory / pending.name
        manifest_path = directory / (name + ".manifest.json")
        pending_manifest = pending.parent / manifest_path.name
        write_json(pending_manifest, manifest)
        read_manifest(pending_manifest)
        os.replace(pending, destination)
        os.replace(pending_manifest, manifest_path)
        bucket = os.environ.get("AWS_S3_BACKUP_BUCKET")
        if bucket:
            prefix = os.environ.get("S3_PREFIX", "database-backups").strip("/")
            base = "s3://" + bucket + "/" + prefix + "/"
            execute(["aws", "s3", "cp", str(destination), base + destination.name, "--server-side-encryption", "AES256"])
            execute(["aws", "s3", "cp", str(manifest_path), base + manifest_path.name, "--server-side-encryption", "AES256"])
        write_json(directory / "latest-backup.json", manifest)
    print("Database backup committed: " + manifest_path.name)


def read_manifest(path):
    try:
        if not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError()
        value = json.loads(path.read_text())
        dump = value["dump"]
        if (type(value["manifest_version"]) is not int or value["manifest_version"] != 1 or
                value["kind"] != "secrethub-database-backup" or dump["format"] != "custom"):
            raise ValueError()
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.dump", dump["file"]):
            raise ValueError()
        if not re.fullmatch(r"[0-9a-f]{64}", dump["sha256"]) or type(dump["size_bytes"]) is not int or dump["size_bytes"] <= 0:
            raise ValueError()
        metadata = value["inventory"]
        if (type(dump["client_major"]) is not int or type(metadata["server_version_num"]) is not int or
                dump["client_major"] <= 0 or metadata["server_version_num"] // 10000 != dump["client_major"]):
            raise ValueError()
        if (not isinstance(metadata["database"], str) or not metadata["database"]
                or any(not isinstance(metadata[key], list) for key in (*RECOVERY_FIELDS, "required_roles"))):
            raise ValueError()
        external = value["external_recovery"]
        deployment = value["deployment"]
        if (external["material_included"] is not False or external["required"] != EXTERNAL_MATERIAL
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", deployment["artifact_digest"])):
            raise ValueError()
        if not all(isinstance(ref, str) and ref.strip() for ref in (deployment["reference"], external["inventory_ref"])):
            raise ValueError()
        for key in ("started_at", "finished_at"):
            if datetime.fromisoformat(value[key]).tzinfo is None:
                raise ValueError()
        return value
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        raise BackupError("Unsupported or invalid backup manifest; unversioned dumps require a reviewed recovery procedure") from None


def verification_sql(manifest, database):
    # pg_restore clears search_path. Evaluate the same inventory as backup
    # before psql commits. No text from the manifest is interpreted as SQL.
    expected = {key: manifest["inventory"][key] for key in RECOVERY_FIELDS}
    expected["database"] = database
    encoded = json.dumps(expected).encode("utf-8").hex()
    query = INVENTORY_SQL.strip().rstrip(";")
    return f"""
SET LOCAL search_path = pg_catalog, public;
DO $verify_inventory$
DECLARE
  actual jsonb;
BEGIN
  actual := ({query})::jsonb;
  IF (actual - 'server_version_num' - 'required_roles')
      IS DISTINCT FROM convert_from(decode('{encoded}', 'hex'), 'UTF8')::jsonb
  THEN RAISE EXCEPTION 'Restored inventory mismatch'; END IF;
END $verify_inventory$;
"""


def restore(source, target, report_dir):
    env = db_environment(target)
    started = now()
    clock_start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="secrethub-restore-") as scratch:
        scratch = Path(scratch)
        remote = source.startswith("s3://")
        if remote:
            manifest_path = scratch / "source.manifest.json"
            execute(["aws", "s3", "cp", source, str(manifest_path)])
        else:
            manifest_path = Path(source)
        manifest = read_manifest(manifest_path)
        archive = manifest["dump"]
        # Verify and import the very same private copy, even if another
        # process replaces the selected backup while we run.
        dump_path = scratch / "verified.dump"
        if remote:
            execute(["aws", "s3", "cp", source.rsplit("/", 1)[0] + "/" + archive["file"], str(dump_path)])
            digest = checksum(dump_path)
        else:
            local = manifest_path.parent / archive["file"]
            if local.lstat().st_size != archive["size_bytes"]:
                raise BackupError("Backup length mismatch; target was not accessed")
            with dump_path.open("xb") as copy:
                digest = checksum(local, copy)
        if dump_path.stat().st_size != archive["size_bytes"] or digest != archive["sha256"]:
            raise BackupError("Backup checksum or length mismatch; target was not accessed")
        major = archive["client_major"]
        if client_major("pg_restore") != major or client_major("psql") != major:
            raise BackupError("Restore clients must match the backup server major")
        sql_path = scratch / "restore.sql"
        execute([tool("pg_restore"), "--exit-on-error", "--format=custom", "--no-owner", "--no-privileges",
                 "--file=" + str(sql_path), str(dump_path)], discard=True)
        psql = [tool("psql"), "--no-password", "--no-psqlrc", "-qAt", "--set=ON_ERROR_STOP=1"]
        target_version = execute(psql + ["-c", "SELECT current_setting('server_version_num')::integer"], env)
        if int(target_version.strip()) // 10000 != major:
            raise BackupError("Target PostgreSQL major is incompatible with this backup")
        guard_path = scratch / "empty-target.sql"
        guard_path.write_text(EMPTY_TARGET_SQL)
        verify_path = scratch / "verify.sql"
        verify_path.write_text(verification_sql(manifest, env["PGDATABASE"]))
        directory = Path(report_dir or os.environ.get("RESTORE_REPORT_DIR") or (manifest_path.parent if not remote else os.environ.get("BACKUP_DIR", ".")))
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Probe report storage before starting a transaction with side effects.
        with tempfile.NamedTemporaryFile(dir=directory):
            pass
        execute(psql + ["--single-transaction", "--file=" + str(guard_path),
                        "--file=" + str(sql_path), "--file=" + str(verify_path)], env, discard=True)
        report = {"report_version": 1, "status": "database_restored", "started_at": started, "finished_at": now(), "duration_seconds": round(time.monotonic() - clock_start, 3), "target_database": env["PGDATABASE"], "backup_sha256": archive["sha256"], "backup_started_at": manifest["started_at"], "remaining_acceptance": REMAINING_ACCEPTANCE}
        report_path = directory / ("restore-" + uuid.uuid4().hex + ".json")
        try:
            write_json(report_path, report)
            write_json(directory / "latest-restore.json", report)
        except OSError:
            raise BackupError("Database import committed but report publication failed; keep target isolated") from None
    print("Database restored; manual application recovery checks remain required. Report: " + report_path.name)


def backup_metrics(directory):
    """Check the local archive offline. Return only fixed, numeric measurements."""
    checked = datetime.now(timezone.utc).timestamp()
    samples = {"check_timestamp_seconds": int(checked), "archive_valid": 0}
    try:
        manifest = read_manifest(directory / "latest-backup.json")
        started = datetime.fromisoformat(manifest["started_at"]).timestamp()
        finished = datetime.fromisoformat(manifest["finished_at"]).timestamp()
        dump = manifest["dump"]
        path = directory / dump["file"]
        if (0 < started <= finished <= checked and
                path.lstat().st_size == dump["size_bytes"] and checksum(path) == dump["sha256"]):
            samples.update(archive_valid=1, finished_timestamp_seconds=int(finished),
                           size_bytes=dump["size_bytes"])
    except (BackupError, OSError, OverflowError, ValueError):
        pass
    for metric, value in samples.items():
        print(f"secrethub_backup_{metric} {value}")
    return 0 if samples["archive_valid"] else 1


def main():
    os.umask(0o077)
    parser = SafeArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("backup")
    metrics_parser = subparsers.add_parser("metrics", help="Check a local backup for node_exporter")
    metrics_parser.add_argument("directory", type=Path, help="Directory containing latest-backup.json")
    restore_parser = subparsers.add_parser("restore")
    restore_parser.add_argument("source", help="Versioned local manifest or explicit S3 manifest URL")
    restore_parser.add_argument("--target", "-t", help="Prefer RESTORE_DATABASE_URL_FILE to keep credentials out of argv")
    restore_parser.add_argument("--report-dir")
    restore_parser.add_argument("--yes", "-y", action="store_true", help="Compatibility flag; empty-target verification is always enforced")
    args = parser.parse_args()
    try:
        if args.action == "metrics":
            return backup_metrics(args.directory)
        if args.action == "backup":
            backup()
        else:
            restore(args.source, connection_url("RESTORE_DATABASE_URL", args.target), args.report_dir)
    except (BackupError, OSError, ValueError, KeyError, TypeError):
        # Do not interpolate arbitrary exceptions; they may include credentials or database contents.
        message = "Backup/restore failed; no database contents or connection credentials emitted"
        exception = sys.exc_info()[1]
        if isinstance(exception, BackupError):
            message = str(exception)
        print("ERROR: " + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
