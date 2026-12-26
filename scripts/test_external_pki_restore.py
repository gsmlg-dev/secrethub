#!/usr/bin/env python3
"""Rehearse database-only rollback on a throwaway PostgreSQL server.

Uses the same Linux loopback-only fixture as test_operator_mtls.py. Requires
MIX_ENV=test mix compile, PostgreSQL tools, psql and Python cryptography.
No production connection parameters or CA credentials are accepted.
"""

import contextlib
import os
from pathlib import Path
import resource
import subprocess
import tempfile

from test_operator_mtls import database, free_ports, repo, scan_db


# Never return certificates, Vault material or private diagnostics to stdout.
DRIVER = """
alias SecretHub.Core.{ExternalFixtures, Repo}
alias SecretHub.Core.PKI.{External, IssuancePolicy}
alias SecretHub.Core.Vault.SealState
cfg = Repo.config()
true = cfg[:hostname] == "127.0.0.1" and is_nil(cfg[:socket_dir])
true = cfg[:database] == "secrethub_test" <> System.fetch_env!("MIX_TEST_PARTITION")
true = cfg[:port] == String.to_integer(System.fetch_env!("DATABASE_PORT"))
true = cfg[:username] == System.fetch_env!("PGUSER")
{:ok, db} = Postgrex.start_link(hostname: cfg[:hostname], port: cfg[:port],
  username: cfg[:username], password: cfg[:password], database: "postgres")
path = System.fetch_env!("PG_TEST_DIR")
%{rows: [[^path]]} = Postgrex.query!(db, "SHOW data_directory", [])
GenServer.stop(db)
Application.put_env(:secrethub_core, :external_pki, %{
  enabled: true, environment_id: "lab", directory: System.fetch_env!("HOME")
})
stage = System.fetch_env!("DRILL_STAGE")
if stage == "prepare", do: :ok = Repo.__adapter__().storage_up(cfg)
{:ok, _} = Repo.start_link()

case stage do
  "prepare" ->
    Ecto.Migrator.run(Repo, :up, all: true, log: false)
    {:ok, %{mode: "legacy"}} = External.status()
  "activate" ->
    {:ok, _} = SealState.start_link(load_timeout: 5_000)
    SecretHub.Core.VaultTestHelpers.await_vault_state(:not_initialized, 6_000)
    {:ok, [share]} = SealState.initialize(1, 1)
    {:ok, %{sealed: false}} = SealState.unseal(share)
    f = ExternalFixtures.root_fixture()
    {:ok, %{id: root}} = External.register_root(ExternalFixtures.public_bundle(f, 1), f.fingerprint)
    f |> Map.put(:root_id, root) |> ExternalFixtures.candidate() |> ExternalFixtures.activate!()
    {:ok, %{mode: "external_required", halted: false}} = External.status()
  "halt" ->
    {:ok, %{revision: revision}} = External.status()
    {:ok, %{halted: true}} = External.halt(revision)
  "restored" ->
    {:error, :witness_mismatch} = External.status()
    mode = Repo.get!(External.Policy, 1).mode
    true = mode == System.fetch_env!("EXPECTED_MODE")
    for operation <- [:legacy_ca, :agent, :app, :server] do
      reason = if mode == "external_required" and operation == :legacy_ca,
        do: :issuer_not_allowed, else: :external_issuer_unavailable
      {:error, ^reason} =
        IssuancePolicy.with_issuer(operation, nil, fn _ -> {:ok, :unexpected} end)
    end
end
IO.puts("@PASS")
"""


def rehearse(env):
    def run(stage, partition, expected=""):
        result = subprocess.run(
            ["mix", "run", "--no-compile", "-e", DRIVER],
            cwd=repo,
            env=dict(env, MIX_TEST_PARTITION=partition, DRILL_STAGE=stage, EXPECTED_MODE=expected),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=120,
        )
        if result.returncode or b"@PASS" not in result.stdout.splitlines():
            raise RuntimeError(f"isolated Core stage failed ({stage})")

    def sql(db, query):
        result = subprocess.run(
            ["psql", "-X", "-qAtw", "--set=ON_ERROR_STOP=1", "--host=127.0.0.1",
             "--port", env["DATABASE_PORT"], "--dbname", db],
            input=query,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=90,
        )
        return result.stdout.strip()

    part = env["MIX_TEST_PARTITION"]
    assert sql("postgres", b"SHOW data_directory") == env["PG_TEST_DIR"].encode()
    run("prepare", part)
    legacy = scan_db(env)
    run("activate", part)
    active = scan_db(env)
    run("halt", part)
    marker = Path(env["HOME"], "issuance-v1")
    current = marker.read_bytes()
    for name, dump in (("legacy", legacy), ("active", active)):
        restored = part + "_" + name
        db = "secrethub_test" + restored
        sql("postgres", f"CREATE DATABASE {db}".encode())
        # Only the pg_dump 17 preamble needs adapting when using a 16 server.
        if int(sql("postgres", b"SHOW server_version_num")) < 170000:
            header, sep, rows = dump.partition(b"\nCOPY ")
            dump = header.replace(b"\nSET transaction_timeout = 0;\n", b"\n", 1) + sep + rows
        sql(db, dump)
        run("restored", restored, "legacy" if name == "legacy" else "external_required")
        assert current == marker.read_bytes()
        print(f"PASS: {name} snapshot cannot resume issuance after a stop", flush=True)


if __name__ == "__main__":
    if not __debug__ or os.geteuid() == 0 or os.environ.get("MIX_ENV") != "test":
        raise SystemExit("Run unprivileged with MIX_ENV=test and Python assertions enabled")
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as handles:
        with database(Path(td).resolve(), handles, free_ports()[0]) as settings:
            rehearse(settings)
