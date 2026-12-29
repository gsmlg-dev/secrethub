# Disposable VM only. Use the last schema before explicit detached scope.
# Separate release invocations must recover the Vault from PostgreSQL.
defmodule SecretHub.Test.KeyringUpgrade do
  alias SecretHub.Core.{
    Audit,
    AuthorizationVersions,
    Policies,
    Preflight,
    Repo,
    RuntimeAuthorization,
    Secrets
  }

  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{Agent, Policy}
  alias SecretHub.Test.KeyringCore

  @previous 20_261_226_000_005
  @scope 20_261_227_000_001
  @bound "upgrade.scoped"
  @global "upgrade.global"

  def prepare do
    fixture(fn ->
      [[nil]] = Repo.query!("SELECT to_regclass('schema_migrations')::text").rows
      @previous = List.last(Ecto.Migrator.run(Repo, :up, to: @previous, log: false))
      false = Preflight.schema_supported?()

      {:ok, _} = SealState.start_link()
      :ok = KeyringCore.initialize(shares())

      {:ok, _} =
        Secrets.create_secret(%{
          name: "Upgrade fixture",
          secret_path: @bound,
          secret_data: %{"value" => "fixture"}
        })

      agent = Repo.insert!(%Agent{agent_id: "allowed", name: "Allowed", status: :active})
      Repo.insert!(%Agent{agent_id: "other", name: "Other", status: :active})
      policy = insert_policy(@bound, ["agent:" <> agent.id])
      insert_policy(@global, [])

      Repo.query!("INSERT INTO agents_policies (agent_id, policy_id) VALUES ($1,$2)", [
        Ecto.UUID.dump!(agent.id),
        policy
      ])

      {:ok, :valid} = Audit.verify_chain()
    end)
  end

  # Current Policy schemas read bindings_detached on write. The previous table
  # has no such column, so seed its original fields directly.
  defp insert_policy(path, bindings) do
    id = Ecto.UUID.bingenerate()

    document = %{
      "version" => "1.0",
      "allowed_secrets" => [path],
      "allowed_operations" => ["read"]
    }

    Repo.query!(
      """
      INSERT INTO policies (id, name, policy_document, entity_bindings, inserted_at, updated_at)
      VALUES ($1, $2, $3, $4, now(), now())
      """,
      [id, path, document, bindings]
    )

    id
  end

  def verify do
    fixture(fn ->
      true = Preflight.schema_supported?()
      %{findings: []} = AuthorizationVersions.report()
      {:ok, _} = SealState.start_link()
      :sealed = KeyringCore.loaded()
      {:error, :sealed} = Secrets.read_decrypted(@bound)
      :ok = KeyringCore.unseal(shares())
      File.rm!(shares())
      {:ok, %{"value" => "fixture"}, _} = Secrets.read_decrypted(@bound)

      [[1]] = Repo.query!("SELECT count(*) FROM agents_policies").rows
      :ok = access("allowed", @bound)
      {:error, :permission_denied} = access("other", @bound)
      :ok = access("other", @global)

      policy = Repo.get_by!(Policy, name: @bound)

      {:ok, %{bindings_detached: true}} =
        Policies.update_runtime_policy(policy.id, %{entity_bindings: []},
          scope: :detached,
          expected_revision: policy.cli_revision
        )

      [[0]] = Repo.query!("SELECT count(*) FROM agents_policies").rows
      refuse_unsafe_rollback()
      true = Preflight.schema_supported?()
      {:error, :permission_denied} = access("allowed", @bound)
      {:error, :permission_denied} = access("other", @bound)
      :ok = access("other", @global)
      {:ok, :valid} = Audit.verify_chain()
    end)
  end

  defp access(agent_id, path) do
    {:ok, result} =
      Repo.transaction(fn ->
        %{id: id} = Repo.get_by!(Agent, agent_id: agent_id)
        AuthorizationVersions.lock_agent_for_share(Repo, id)
        RuntimeAuthorization.authorize_subject("agent:" <> id, path, "read")
      end)

    result
  end

  defp refuse_unsafe_rollback do
    # Exercise only this migration, even when newer migrations are packaged.
    Code.require_file(
      Path.join(
        Ecto.Migrator.migrations_path(Repo),
        "#{@scope}_preserve_policy_binding_scope.exs"
      )
    )

    Ecto.Migrator.down(Repo, @scope, SecretHub.Core.Repo.Migrations.PreservePolicyBindingScope,
      log: false
    )

    raise "unsafe policy downgrade unexpectedly succeeded"
  rescue
    error in Postgrex.Error ->
      "Rebind or delete detached policies before downgrading" = error.postgres.message
  end

  defp shares, do: Path.join(System.fetch_env!("RELEASE_TMP"), "upgrade-shares")

  defp fixture(fun) do
    Application.load(:secrethub_core)
    "secrethub_upgrade" = Repo.config()[:database]

    {:ok, _, _} =
      Ecto.Migrator.with_repo(
        Repo,
        fn repo ->
          [["secrethub_upgrade"]] = repo.query!("SELECT current_database()").rows
          fun.()
        end,
        pool_size: 4
      )
  end
end
