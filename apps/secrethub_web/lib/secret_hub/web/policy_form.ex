defmodule SecretHub.Web.PolicyForm do
  @moduledoc """
  Shared presentation of runtime subjects, grants and errors in policy management.
  Only item labels and canonical identifiers are kept in the LiveView.
  """

  alias SecretHub.Core.{Agents, Apps, Policies, PolicyEvaluator}

  def get_policy(id) do
    case Ecto.UUID.cast(id) do
      {:ok, uuid} -> Policies.get_policy(uuid)
      :error -> {:error, :not_found}
    end
  end

  def subjects(bindings) do
    {:ok, applications} = Apps.list_apps()

    agents =
      Enum.map(Agents.list_agents(), fn agent ->
        {"agent:" <> agent.id, "Agent · #{agent.name} (#{agent.agent_id})"}
      end)

    apps = Enum.map(applications, &{"application:" <> &1.id, "Application · #{&1.name}"})

    # Keep the original selection visible, including workload and legacy IDs.
    # Core resolves the selected subjects again under the authorization lock.
    (agents ++ apps ++ Enum.map(bindings, &{&1, "Existing binding"}))
    |> Enum.uniq_by(&elem(&1, 0))
    |> Enum.sort_by(&elem(&1, 1))
  end

  def operations(existing) do
    # Keep valid legacy dynamic grants visible when editing. This editor
    # offers new grants only for static resources and host credentials.
    PolicyEvaluator.runtime_operations()
    |> Enum.reject(&(&1 in ~w(generate renew revoke) and &1 not in existing))
  end

  def errors(%Ecto.Changeset{} = changeset) do
    Enum.map(changeset.errors, fn {field, {message, _opts}} ->
      "#{Phoenix.Naming.humanize(field)} #{message}"
    end)
  end

  def errors(:stale_policy),
    do: ["Policy changed. Reload and review the current version before retrying."]

  def errors(:not_found), do: ["Policy no longer exists."]

  def errors(:missing_subject),
    do: ["Unknown subject. Refresh the list and review your selection."]

  def errors(:ambiguous_subject), do: ["Select a specific Agent or application for this binding."]
  def errors(:invalid_scope), do: ["Choose a valid scope and matching subjects."]
  def errors(:audit_unavailable), do: ["Audit unavailable. The policy change was cancelled."]
  def errors(_), do: ["Could not apply this policy change. Refresh the list before retrying."]
end
