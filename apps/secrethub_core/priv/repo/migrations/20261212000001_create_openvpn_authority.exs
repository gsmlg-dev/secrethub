defmodule SecretHub.Core.Repo.Migrations.CreateOpenVPNAuthority do
  use Ecto.Migration

  def change do
    create table(:openvpn_authorities, primary_key: false) do
      add(:id, :text, primary_key: true)
      add(:server_name, :text, null: false)
      add(:port, :integer, null: false)
      add(:ca_certificate, :text, null: false)
      add(:crl, :text, null: false)
      add(:encrypted_issuer, :binary, null: false)
      add(:output_secret_id, references(:secrets, type: :uuid), null: false)
      timestamps(type: :utc_datetime)
    end

    create(constraint(:openvpn_authorities, "one_openvpn_authority", check: "id = 'openvpn'"))

    create table(:openvpn_clients, primary_key: false) do
      add(:name, :text, primary_key: true)
      add(:serial, :text, null: false)
      add(:certificate, :text, null: false)
      add(:encrypted_key, :binary)
      add(:enabled, :boolean, null: false)
      add(:passphrase_protected, :boolean, null: false, default: false)
      add(:expires_at, :utc_datetime, null: false)
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:openvpn_clients, [:serial]))

    execute(
      """
      CREATE FUNCTION secrethub_openvpn_output_guard() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF current_setting('secrethub.openvpn_publication', true) IS DISTINCT FROM 'on' AND EXISTS
          (SELECT 1 FROM openvpn_authorities WHERE output_secret_id = OLD.id) THEN
          RAISE EXCEPTION 'managed_openvpn_output' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
      END $$;
      """,
      "DROP FUNCTION secrethub_openvpn_output_guard()"
    )

    execute(
      """
      CREATE TRIGGER openvpn_material_update BEFORE UPDATE OF encrypted_data,version,secret_path,engine_type,secret_type,rotation_enabled ON secrets
      FOR EACH ROW EXECUTE FUNCTION secrethub_openvpn_output_guard()
      """,
      "DROP TRIGGER openvpn_material_update ON secrets"
    )
  end
end
