defmodule SecretHub.Core.Repo.Migrations.ExternalIssuance do
  use Ecto.Migration

  def up do
    create table(:pki_external_roots, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:environment_id, :string, null: false)
      add(:fingerprint, :string, null: false)
      add(:spki_sha256, :string, null: false)
      add(:der, :binary, null: false)
      add(:crl, :binary, null: false)
      add(:crl_number, :bigint, null: false)
      add(:next_update, :utc_datetime, null: false)
      add(:valid_until, :utc_datetime, null: false)
      add(:certificate_id, references(:certificates, type: :uuid))
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:pki_external_roots, [:fingerprint]))
    create(unique_index(:pki_external_roots, [:spki_sha256]))
    create(unique_index(:pki_external_roots, [:certificate_id]))

    create table(:pki_intermediate_requests, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:root_id, references(:pki_external_roots, type: :uuid), null: false)
      add(:certificate_id, references(:certificates, type: :uuid))
      add(:state, :string, null: false)
      add(:bundle, :binary, null: false)
      add(:digest, :string, null: false)
      add(:spki_sha256, :string, null: false)
      add(:key_ciphertext, :binary)
      add(:expires_at, :utc_datetime, null: false)
      add(:validity_limit, :utc_datetime, null: false)
      add(:der, :binary)
      add(:serial, :string)
      add(:response_digest, :string)
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:pki_intermediate_requests, [:spki_sha256]))
    create(unique_index(:pki_intermediate_requests, [:digest]))
    create(unique_index(:pki_intermediate_requests, [:certificate_id]))
    create(unique_index(:pki_intermediate_requests, [:root_id, :serial]))
    create(unique_index(:pki_intermediate_requests, [:state], where: "state='active'"))

    create(
      constraint(:pki_intermediate_requests, :valid_request_state,
        check:
          "state IN ('exported','imported','active','superseded','cancelled','expired','revoked')"
      )
    )

    create table(:pki_issuance_policy, primary_key: false) do
      add(:id, :integer, primary_key: true)
      add(:mode, :string, null: false)
      add(:version, :integer, null: false)
      add(:revision, :bigint, null: false)
      add(:environment_id, :string)
      add(:active_request_id, references(:pki_intermediate_requests, type: :uuid))
      add(:halted, :boolean, null: false, default: false)
      add(:checkpoint, :string)
    end

    create(
      constraint(:pki_issuance_policy, :singleton_mode,
        check: """
          id=1 AND version>=1 AND revision>=0 AND
          ((mode='legacy' AND environment_id IS NULL AND active_request_id IS NULL)
          OR (mode='staging' AND environment_id IS NOT NULL AND active_request_id IS NULL)
          OR (mode='external_required' AND environment_id IS NOT NULL AND active_request_id IS NOT NULL))
        """
      )
    )

    execute("INSERT INTO pki_issuance_policy(id,mode,version,revision) VALUES(1,'legacy',1,0)")

    execute("""
    CREATE FUNCTION sh_pki_keep_external() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_OP = 'DELETE' OR NEW.revision <= OLD.revision OR NEW.version < OLD.version
        OR (OLD.mode = 'external_required' AND NEW.mode <> 'external_required')
        OR (OLD.environment_id IS NOT NULL AND NEW.environment_id IS DISTINCT FROM OLD.environment_id)
      THEN RAISE EXCEPTION 'invalid PKI policy transition'; END IF;
      RETURN NEW;
    END $$
    """)

    execute(
      "CREATE TRIGGER protect_pki_mode BEFORE DELETE OR UPDATE ON pki_issuance_policy FOR EACH ROW EXECUTE FUNCTION sh_pki_keep_external()"
    )
  end

  def down do
    execute("""
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pki_issuance_policy WHERE mode='legacy' AND revision=0)
      THEN RAISE EXCEPTION 'refuse rollback of enrolled external PKI'; END IF;
    END $$
    """)

    drop(table(:pki_issuance_policy))
    execute("DROP FUNCTION sh_pki_keep_external()")
    drop(table(:pki_intermediate_requests))
    drop(table(:pki_external_roots))
  end
end
