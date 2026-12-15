defmodule SecretHub.Core.Repo.Migrations.AddAcmeExternalAccountBinding do
  use Ecto.Migration

  def change do
    alter table(:acme_accounts) do
      add(:eab_secret_id, references(:secrets, type: :uuid, on_delete: :restrict))
    end

    create(index(:acme_accounts, [:eab_secret_id]))
  end
end
