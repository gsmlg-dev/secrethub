defmodule SecretHub.Core.Repo.Migrations.VersionAgentDecisions do
  use Ecto.Migration

  def change do
    alter table(:agent_enrollments) do
      add(:decision_revision, :integer, null: false, default: 1)
    end

    create(index(:agent_enrollments, [:status, :id]))
  end
end
