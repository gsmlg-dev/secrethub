defmodule SecretHub.Core.Repo.Migrations.PreservePolicyBindingScope do
  use Ecto.Migration

  def up do
    # Existing empty arrays have no provenance. Keep their global semantics.
    alter table(:policies) do
      add(:bindings_detached, :boolean, null: false, default: false)
    end

    # Scope follows the transition, including direct SQL writers. Every change
    # of scope also changes entity_bindings, so the existing authorization
    # epoch and CLI revision triggers already invalidate stale decisions.
    execute("""
    CREATE FUNCTION secrethub_policy_binding_scope() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.entity_bindings IS NULL THEN
        RAISE EXCEPTION 'Policy entity bindings must be an array';
      ELSIF cardinality(NEW.entity_bindings) > 0 OR TG_OP = 'INSERT' THEN
        NEW.bindings_detached := false;
      ELSE
        NEW.bindings_detached := OLD.bindings_detached
          OR coalesce(cardinality(OLD.entity_bindings), 1) > 0;
      END IF;
      RETURN NEW;
    END $$;
    """)

    execute("""
    CREATE TRIGGER policy_binding_scope BEFORE INSERT OR UPDATE ON policies
      FOR EACH ROW EXECUTE FUNCTION secrethub_policy_binding_scope();
    """)

    # Removed typed Agent links must also leave the compatibility join.
    # Otherwise a legacy token or a binding backfill could restore access.
    execute("""
    CREATE FUNCTION secrethub_remove_agent_policy_links() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      DELETE FROM agents_policies ap WHERE ap.policy_id = OLD.id AND (
        NEW.bindings_detached OR (
          ('agent:' || ap.agent_id::text) = ANY(OLD.entity_bindings)
          AND NOT (('agent:' || ap.agent_id::text) = ANY(NEW.entity_bindings))
        )
      );
      RETURN NULL;
    END $$;
    """)

    execute("""
    CREATE TRIGGER policy_remove_agent_links AFTER UPDATE OF entity_bindings ON policies
      FOR EACH ROW WHEN (OLD.entity_bindings IS DISTINCT FROM NEW.entity_bindings)
      EXECUTE FUNCTION secrethub_remove_agent_policy_links();
    """)
  end

  def down do
    execute("LOCK TABLE policies IN ACCESS EXCLUSIVE MODE")

    execute("""
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM policies WHERE bindings_detached) THEN
        RAISE EXCEPTION 'Rebind or delete detached policies before downgrading';
      END IF;
    END $$;
    """)

    execute("DROP TRIGGER policy_remove_agent_links ON policies")
    execute("DROP FUNCTION secrethub_remove_agent_policy_links()")
    execute("DROP TRIGGER policy_binding_scope ON policies")
    execute("DROP FUNCTION secrethub_policy_binding_scope()")

    alter table(:policies) do
      remove(:bindings_detached)
    end
  end
end
