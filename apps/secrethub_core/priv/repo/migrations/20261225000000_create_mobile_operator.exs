defmodule SecretHub.Core.Repo.Migrations.CreateMobileOperator do
  use Ecto.Migration

  def change do
    create table(:operator_pairs, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:environment_id, :string, null: false)
      add(:nonce, :string, null: false)
      add(:invitation_sha256, :string, null: false)
      add(:origin, :string, null: false)
      add(:root_sha256, :string, null: false)
      add(:state, :string, null: false)
      add(:expires_at, :utc_datetime, null: false)
      timestamps(type: :utc_datetime)
    end

    create table(:operator_devices, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:pair_id, references(:operator_pairs, type: :uuid), null: false)
      add(:environment_id, :string, null: false)
      add(:label, :string, null: false)
      add(:state, :string, null: false)
      add(:device_version, :integer, null: false)
      add(:capabilities, {:array, :string}, null: false)
      add(:leaf_sha256, :string, null: false)
      add(:issuer_sha256, :string, null: false)
      add(:kt_sha256, :string, null: false)
      add(:key_id, :string, null: false)
      add(:ka_spki, :binary, null: false)
      add(:not_before, :utc_datetime, null: false)
      add(:not_after, :utc_datetime, null: false)
      timestamps(type: :utc_datetime)
    end

    for field <- [:pair_id, :leaf_sha256, :key_id, :kt_sha256] do
      create(unique_index(:operator_devices, [field]))
    end

    create table(:operator_operations, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:device_id, references(:operator_devices, type: :uuid), null: false)
      add(:device_version, :integer, null: false)
      add(:client_operation_id, :uuid, null: false)
      add(:action, :string, null: false)
      add(:signing_hash, :binary, null: false)
      add(:state, :string, null: false)
      add(:result, :string)
      add(:expires_at, :utc_datetime, null: false)
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:operator_operations, [:device_id, :client_operation_id]))
    create(index(:operator_operations, [:state, :expires_at]))
  end
end
