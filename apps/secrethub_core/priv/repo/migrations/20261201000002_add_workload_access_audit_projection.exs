defmodule SecretHub.Core.Repo.Migrations.AddWorkloadAccessAuditProjection do
  use Ecto.Migration

  @fields [
    principal_type: :text,
    workload_binding_id: :uuid,
    cluster_id: :uuid,
    node_uid: :text,
    kubernetes_namespace: :text,
    service_account_uid: :text,
    pod_uid: :text,
    client_correlation_id: :uuid
  ]

  def up do
    alter table(:access_audit_requests) do
      for {field, type} <- @fields, do: add(field, type)
    end

    create(
      index(:access_audit_requests, [:client_correlation_id, :started_at, :id],
        name: :access_audit_requests_mount_id_index,
        where: "client_correlation_id IS NOT NULL"
      )
    )
  end

  def down do
    execute("SELECT pg_advisory_xact_lock(hashtextextended('secrethub:access-audit:v1', 0))")

    execute("""
    DO $$
    BEGIN
      IF EXISTS (SELECT 1 FROM access_audit_requests WHERE principal_type IS NOT NULL)
         OR EXISTS (SELECT 1 FROM access_audit_events WHERE envelope->>'schema_version' = '3')
      THEN
        RAISE EXCEPTION 'Retained workload audit evidence requires the additive projection schema';
      END IF;
    END
    $$;
    """)

    drop(index(:access_audit_requests, [], name: :access_audit_requests_mount_id_index))

    alter table(:access_audit_requests) do
      for {field, _type} <- @fields, do: remove(field)
    end
  end
end
