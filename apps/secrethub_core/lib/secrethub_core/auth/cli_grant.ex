defmodule SecretHub.Core.Auth.CliGrant do
  @moduledoc """
  The exact role and policy rows authorized by a mobile CLI approval.

  The public selection is the role's database id, never its login RoleID.
  Policy writes already take the authorization epoch exclusively before
  changing any rows. A shared lock covers name/UUID resolution, including
  newly inserted policies and name collisions, until the decision commits.
  """

  import Ecto.Query

  alias SecretHub.Core.Auth.AppRole
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.{AuthorizationEpoch, Policy, Role}

  @policy_fields ~w(id name cli_revision deny_policy policy_document entity_bindings max_ttl_seconds)a
  @role_fields ~w(id role_id role_name cli_revision auth_type enabled)a
  @uuid ~r/\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z/

  def eligible_roles do
    from(r in Role, where: r.auth_type == "approle" and r.enabled == true)
  end

  def by_ref(id, lock?) do
    role = load(where(eligible_roles(), [r], r.id == ^id), lock?)
    if role, do: snapshot(role), else: {:error, :not_found}
  end

  # Called with the request row locked. Policy rows in this snapshot are also
  # the rows passed to the HTTP policy evaluator. Never resolve them a second
  # time after checking the digest.
  def current(%{role_id: id, approval_digest: expected}) when is_binary(expected) do
    with %Role{} = role <- load(where(eligible_roles(), [r], r.role_id == ^id), true),
         {:ok, %{digest: ^expected}} = ok <- snapshot(role) do
      ok
    else
      _ -> {:error, :grant_changed}
    end
  end

  defp load(query, true) do
    true = Repo.in_transaction?()
    Repo.one!(from(e in AuthorizationEpoch, where: e.id == 1, lock: "FOR SHARE"))
    Repo.one(lock(query, "FOR SHARE"))
  end

  defp load(query, false), do: Repo.one(query)

  def snapshot(role) do
    refs = AppRole.role_policies(role)

    with true <- Enum.all?(refs, &is_binary/1),
         rows = resolve(refs),
         true <- Enum.all?(refs, &resolved?(&1, rows)) do
      effect = {
        :mobile_cli_v1,
        Map.take(role, @role_fields),
        refs,
        AppRole.token_ttl_seconds(),
        Enum.map(rows, &Map.take(&1, @policy_fields))
      }

      bytes = :erlang.term_to_binary(effect, [:deterministic])
      digest = Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
      {:ok, %{digest: digest, role: role, policies: rows}}
    else
      _ -> {:error, :preview_unavailable}
    end
  end

  # Preserve VaultTokenAuth's existing policy name OR canonical UUID lookup.
  def resolve([]), do: []

  def resolve(refs) when is_list(refs) do
    names = Enum.map(refs, &to_string/1)
    ids = Enum.filter(names, &Regex.match?(@uuid, &1))

    Repo.all(from(p in Policy, where: p.name in ^names or p.id in ^ids, order_by: p.id))
  end

  def resolve(_), do: []

  defp resolved?(ref, rows) do
    Enum.any?(rows, &(&1.name == ref or &1.id == String.downcase(ref)))
  end
end
