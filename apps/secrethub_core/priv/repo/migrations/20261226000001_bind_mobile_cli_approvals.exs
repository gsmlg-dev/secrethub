defmodule SecretHub.Core.Repo.Migrations.BindMobileCliApprovals do
  use Ecto.Migration

  def change do
    alter table(:cli_access_requests) do
      # Existing and Web-approved logins keep their original semantics.
      add(:approval_digest, :string, size: 64)
    end

    for table_name <- [:roles, :policies] do
      alter table(table_name) do
        add(:cli_revision, :bigint, null: false, default: 0)
      end
    end

    # Reverting a policy, or disabling and re-enabling a role in the same
    # second, must not revive a mobile grant. Ignore SecretID use counters.
    execute(
      """
      CREATE FUNCTION secrethub_cli_revision() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        NEW.cli_revision := OLD.cli_revision + 1;
        RETURN NEW;
      END
      $$;
      """,
      "DROP FUNCTION secrethub_cli_revision()"
    )

    execute(
      """
      CREATE TRIGGER role_cli_revision BEFORE UPDATE ON roles
      FOR EACH ROW WHEN (
        ROW(OLD.role_id, OLD.role_name, OLD.auth_type, OLD.enabled, OLD.policies,
            OLD.metadata->'policies')
        IS DISTINCT FROM
        ROW(NEW.role_id, NEW.role_name, NEW.auth_type, NEW.enabled, NEW.policies,
            NEW.metadata->'policies')
      ) EXECUTE FUNCTION secrethub_cli_revision()
      """,
      "DROP TRIGGER role_cli_revision ON roles"
    )

    execute(
      """
      CREATE TRIGGER policy_cli_revision BEFORE UPDATE ON policies
      FOR EACH ROW WHEN (
        ROW(OLD.name, OLD.policy_document, OLD.deny_policy, OLD.entity_bindings, OLD.max_ttl_seconds)
        IS DISTINCT FROM
        ROW(NEW.name, NEW.policy_document, NEW.deny_policy, NEW.entity_bindings, NEW.max_ttl_seconds)
      ) EXECUTE FUNCTION secrethub_cli_revision()
      """,
      "DROP TRIGGER policy_cli_revision ON policies"
    )
  end
end
