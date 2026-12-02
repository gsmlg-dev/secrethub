defmodule SecretHub.Core.Repo.Migrations.CreateKubernetesBindings do
  use Ecto.Migration

  @subject "kubernetes_workload:"
  @uuid "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
  @tables ~w(kubernetes_clusters kubernetes_node_bindings kubernetes_workload_bindings)

  def up do
    create table(:kubernetes_clusters, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:name, :text, null: false)
      add(:enabled, :boolean, null: false, default: true)
      add(:revision, :bigint, null: false, default: 1)
      timestamps(type: :utc_datetime_usec)
    end

    create table(:kubernetes_node_bindings, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:cluster_id, references(:kubernetes_clusters, type: :uuid), null: false)
      add(:agent_id, references(:agents, type: :uuid, on_delete: :delete_all), null: false)
      add(:node_name, :text, null: false)
      add(:node_uid, :text, null: false)
      add(:enabled, :boolean, null: false, default: true)
      add(:revision, :bigint, null: false, default: 1)
      timestamps(type: :utc_datetime_usec)
    end

    create(unique_index(:kubernetes_node_bindings, [:agent_id], where: "enabled"))
    create(unique_index(:kubernetes_node_bindings, [:cluster_id, :node_name], where: "enabled"))
    create(unique_index(:kubernetes_node_bindings, [:cluster_id, :node_uid], where: "enabled"))

    create table(:kubernetes_workload_bindings, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:cluster_id, references(:kubernetes_clusters, type: :uuid), null: false)
      add(:namespace, :text, null: false)
      add(:service_account_name, :text, null: false)
      add(:service_account_uid, :text, null: false)
      add(:enabled, :boolean, null: false, default: true)
      add(:revision, :bigint, null: false, default: 1)
      timestamps(type: :utc_datetime_usec)
    end

    create(
      unique_index(
        :kubernetes_workload_bindings,
        [:cluster_id, :namespace, :service_account_name, :service_account_uid],
        name: :kubernetes_workload_identity
      )
    )

    for table <- @tables do
      create(constraint(table, "#{table}_positive_revision", check: "revision > 0"))
    end

    execute("""
    CREATE FUNCTION secrethub_kubernetes_binding_revision() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.id <> OLD.id THEN RAISE EXCEPTION 'Kubernetes binding identity is immutable'; END IF;
      NEW.revision := OLD.revision + 1;
      RETURN NEW;
    END $$;
    """)

    execute("""
    CREATE FUNCTION secrethub_kubernetes_binding_changed() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      UPDATE authorization_epochs SET version = version + 1 WHERE id = 1;
      RETURN NULL;
    END $$;
    """)

    for table <- @tables do
      execute("""
      CREATE TRIGGER #{table}_authorization_write_lock
        BEFORE INSERT OR UPDATE OR DELETE ON #{table} FOR EACH STATEMENT
        EXECUTE FUNCTION secrethub_authorization_write_lock();
      """)

      execute("""
      CREATE TRIGGER #{table}_revision BEFORE UPDATE ON #{table} FOR EACH ROW
        EXECUTE FUNCTION secrethub_kubernetes_binding_revision();
      """)

      execute("""
      CREATE TRIGGER #{table}_authorization_changed
        AFTER INSERT OR UPDATE OR DELETE ON #{table} FOR EACH STATEMENT
        EXECUTE FUNCTION secrethub_kubernetes_binding_changed();
      """)
    end

    change_subject_kind("agent|application|kubernetes_workload")

    execute("""
    CREATE FUNCTION secrethub_kubernetes_workload_subject() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_OP = 'INSERT' THEN
        INSERT INTO authorization_subject_versions(subject) VALUES ('#{@subject}' || NEW.id::text);
      ELSE
        PERFORM secrethub_bump_authorization_subjects(ARRAY['#{@subject}' || OLD.id::text]);
      END IF;
      RETURN NULL;
    END $$;
    """)

    execute("""
    CREATE TRIGGER kubernetes_workload_subject
      AFTER INSERT OR UPDATE OR DELETE ON kubernetes_workload_bindings FOR EACH ROW
      EXECUTE FUNCTION secrethub_kubernetes_workload_subject();
    """)

    execute("""
    CREATE FUNCTION secrethub_kubernetes_policy_scope_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF cardinality(NEW.entity_bindings) = 0 AND
         EXISTS(SELECT 1 FROM unnest(OLD.entity_bindings) x WHERE x ~ '^#{@subject}') THEN
        RAISE EXCEPTION 'Kubernetes workload policy cannot become global';
      END IF;
      RETURN NEW;
    END $$;
    """)

    execute("""
    CREATE TRIGGER kubernetes_policy_scope_guard BEFORE UPDATE ON policies FOR EACH ROW
      EXECUTE FUNCTION secrethub_kubernetes_policy_scope_guard();
    """)
  end

  def down do
    # Never remove a typed association implicitly. In particular removing its
    # last subject must not turn a formerly workload-only policy into a global grant.
    execute("""
    DO $$ BEGIN
      PERFORM id FROM authorization_epochs WHERE id = 1 FOR UPDATE;
      IF EXISTS(SELECT 1 FROM policies, unnest(entity_bindings) b WHERE b ~ '^#{@subject}') THEN
        RAISE EXCEPTION 'Remove Kubernetes policy associations before rolling back the bindings migration';
      END IF;
    END $$;
    """)

    execute("DROP TRIGGER kubernetes_policy_scope_guard ON policies")
    execute("DROP FUNCTION secrethub_kubernetes_policy_scope_guard()")
    Enum.each(Enum.reverse(@tables), &drop(table(&1)))
    execute("DROP FUNCTION secrethub_kubernetes_workload_subject()")
    execute("DROP FUNCTION secrethub_kubernetes_binding_changed()")
    execute("DROP FUNCTION secrethub_kubernetes_binding_revision()")
    execute("DELETE FROM authorization_subject_versions WHERE subject ~ '^#{@subject}'")
    change_subject_kind("agent|application")
  end

  defp change_subject_kind(kinds) do
    execute(
      "ALTER TABLE authorization_subject_versions DROP CONSTRAINT authorization_subject_shape"
    )

    execute("""
    ALTER TABLE authorization_subject_versions ADD CONSTRAINT authorization_subject_shape
      CHECK (subject ~ '^(#{kinds}):#{@uuid}$' AND version > 0);
    """)

    execute("""
    CREATE OR REPLACE FUNCTION secrethub_authorization_policy_changed() RETURNS trigger LANGUAGE plpgsql AS $$
    DECLARE subjects text[] := ARRAY[]::text[]; identifier text;
    BEGIN
      IF TG_OP <> 'INSERT' THEN subjects := subjects || OLD.entity_bindings; END IF;
      IF TG_OP <> 'DELETE' THEN subjects := subjects || NEW.entity_bindings; END IF;
      IF (TG_OP <> 'INSERT' AND cardinality(OLD.entity_bindings) = 0)
        OR (TG_OP <> 'DELETE' AND cardinality(NEW.entity_bindings) = 0)
        OR EXISTS (SELECT 1 FROM unnest(subjects) x WHERE x !~ '^(#{kinds}):') THEN
        UPDATE authorization_epochs SET version = version + 1 WHERE id = 1;
      END IF;
      PERFORM secrethub_bump_authorization_subjects(ARRAY(
        SELECT x FROM unnest(subjects) x WHERE x ~ '^(#{kinds}):'
      ));
      FOR identifier IN SELECT DISTINCT substring(x FROM 13) FROM unnest(subjects) x WHERE x LIKE 'application:%' LOOP
        UPDATE applications SET policies = ARRAY(
          SELECT name FROM policies WHERE ('application:' || identifier) = ANY(entity_bindings) ORDER BY name
        ) WHERE id::text = identifier;
      END LOOP;
      RETURN NULL;
    END $$;
    """)

    execute("""
    CREATE OR REPLACE FUNCTION secrethub_typed_policy_guard() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF EXISTS(SELECT 1 FROM upgrade_gates WHERE name = 'typed_runtime_authorization') AND
        EXISTS(SELECT 1 FROM unnest(NEW.entity_bindings) x WHERE x !~ '^(#{kinds}):#{@uuid}$') THEN
        RAISE EXCEPTION 'typed authorization binding required';
      END IF;
      RETURN NEW;
    END $$;
    """)
  end
end
