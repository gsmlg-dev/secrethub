defmodule SecretHub.Core.Repo.Migrations.BindOperatorPush do
  use Ecto.Migration

  def change do
    alter table(:operator_devices) do
      add(:push_generation, :bigint, null: false, default: 0)
    end

    create table(:operator_push_endpoints, primary_key: false) do
      add(:id, :uuid, primary_key: true)

      add(:device_id, references(:operator_devices, type: :uuid, on_delete: :delete_all),
        null: false
      )

      add(:revision, :uuid, null: false)
      add(:platform, :string, null: false)
      add(:app_id, :string, null: false)
      add(:environment, :string, null: false)
      add(:token_ciphertext, :binary, null: false)
      add(:token_sha256, :string, size: 64, null: false)
      add(:key_version, :integer, null: false)
      add(:disabled_at, :utc_datetime)
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:operator_push_endpoints, [:device_id]))

    create(
      unique_index(:operator_push_endpoints, [:platform, :environment, :app_id, :token_sha256],
        name: :operator_push_destination,
        where: "disabled_at IS NULL"
      )
    )
  end
end
