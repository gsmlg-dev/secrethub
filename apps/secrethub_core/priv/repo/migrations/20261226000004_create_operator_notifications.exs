defmodule SecretHub.Core.Repo.Migrations.CreateOperatorNotifications do
  use Ecto.Migration

  def change do
    create table(:operator_notifications, primary_key: false) do
      add(:id, :uuid, primary_key: true)
      add(:kind, :string, null: false)
      add(:subject_id, :uuid, null: false)
      add(:generation, :integer, null: false)
      add(:device_id, :uuid, null: false)
      add(:device_version, :integer, null: false)
      # A delivery must not follow a rebound or recycled token.
      add(:endpoint_revision, :uuid, null: false)
      add(:state, :string, null: false, default: "queued")
      add(:attempts, :integer, null: false, default: 0)
      add(:lease_id, :uuid)
      add(:next_at, :utc_datetime, null: false)
      timestamps(type: :utc_datetime)
    end

    create(unique_index(:operator_notifications, [:kind, :subject_id, :device_id]))
    create(index(:operator_notifications, [:state, :next_at, :id]))

    create(
      index(:operator_notifications, [:updated_at],
        where: "state IN ('sent', 'discarded', 'invalid_token')"
      )
    )

    create(
      constraint(:operator_notifications, :operator_notification_state,
        check:
          "state IN ('queued','leased','sent','discarded','invalid_token','failed') AND (state='leased')=(lease_id IS NOT NULL)"
      )
    )
  end
end
