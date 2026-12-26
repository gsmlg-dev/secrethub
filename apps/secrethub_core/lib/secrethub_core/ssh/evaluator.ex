defmodule SecretHub.Core.SSH.Evaluator do
  @moduledoc "Pure directed SSH policy: identity sources to endpoint destinations. Deny overrides allow."
  alias SecretHub.Core.SSH.Identities

  def decision(inventory, identity_id, destination, destination_user, now \\ DateTime.utc_now()) do
    matches =
      for rule <- inventory.rules,
          rule.destination_user == destination_user,
          source?(inventory, rule, identity_id),
          destination?(inventory, rule, destination),
          do: {rule, rule_state(rule, now)}

    allow = for {%{effect: "allow", id: id}, :active} <- matches, do: id

    deny =
      for {%{effect: effect, id: id}, state} <- matches,
          state == :invalid or (state == :active and effect == "deny"),
          do: id

    %{
      allowed: allow != [] and deny == [],
      allow_rules: Enum.sort(allow),
      deny_rules: Enum.sort(deny)
    }
  end

  def rule_state(%{enabled: true} = rule, now) do
    case window(Map.get(rule, :starts_at), Map.get(rule, :ends_at)) do
      {:ok, starts_at, ends_at} ->
        cond do
          starts_at && DateTime.compare(now, starts_at) == :lt -> :scheduled
          ends_at && DateTime.compare(now, ends_at) != :lt -> :expired
          true -> :active
        end

      {:error, :invalid_window} ->
        :invalid
    end
  end

  def rule_state(_, _), do: :disabled

  @doc "Validates optional ISO 8601 boundaries and normalizes them to UTC whole seconds."
  def window(start_value, end_value) do
    with {:ok, starts_at} <- boundary(start_value),
         {:ok, ends_at} <- boundary(end_value),
         true <-
           is_nil(starts_at) or is_nil(ends_at) or DateTime.compare(starts_at, ends_at) == :lt do
      {:ok, starts_at, ends_at}
    else
      _ -> {:error, :invalid_window}
    end
  end

  defp boundary(nil), do: {:ok, nil}

  defp boundary(value) when is_binary(value) and byte_size(value) <= 35 do
    case DateTime.from_iso8601(value) do
      {:ok, %{microsecond: {0, _}} = at, _offset} -> {:ok, DateTime.truncate(at, :second)}
      _ -> {:error, :invalid_window}
    end
  end

  defp boundary(_), do: {:error, :invalid_window}

  def edges(inventory, now \\ DateTime.utc_now()) do
    users = inventory.rules |> Enum.map(& &1.destination_user) |> Enum.uniq()

    for identity <- inventory.identities,
        Identities.usable?(identity, now),
        endpoint <- inventory.endpoints,
        endpoint.approved and endpoint.host_keys != [],
        user <- users,
        decision(inventory, identity.id, endpoint.agent_id, user, now).allowed do
      %{identity_id: identity.id, destination_agent_id: endpoint.agent_id, destination_user: user}
    end
    |> Enum.uniq()
    |> Enum.sort()
  end

  def diff(before, after_inventory, now \\ DateTime.utc_now()) do
    before_edges = MapSet.new(edges(before, now))
    after_edges = MapSet.new(edges(after_inventory, now))

    %{
      gained: MapSet.difference(after_edges, before_edges) |> Enum.sort(),
      lost: MapSet.difference(before_edges, after_edges) |> Enum.sort()
    }
  end

  def group_members(inventory, kind, id) do
    case Enum.find(inventory.groups, &(&1.id == id and &1.kind == kind)) do
      %{kind: "host", agent_ids: ids} -> ids
      %{kind: "identity", identity_ids: ids} -> ids
      _ -> []
    end
  end

  @doc "Rules whose time boundaries may affect this identity, including through groups."
  def identity_rules(inventory, identity_id) do
    Enum.filter(inventory.rules, &(&1.enabled and source?(inventory, &1, identity_id)))
  end

  # Limit repeated evaluations to destinations reachable by some allow rule.
  def candidate_endpoints(inventory, rules) do
    allows = Enum.filter(rules, &(&1.effect == "allow"))

    Enum.filter(inventory.endpoints, fn endpoint ->
      endpoint.approved and endpoint.host_keys != [] and
        Enum.any?(allows, &destination?(inventory, &1, endpoint.agent_id))
    end)
  end

  defp source?(_, %{source_kind: "identity", source_id: id}, identity_id), do: id == identity_id

  defp source?(inventory, %{source_kind: "identity_group", source_id: id}, identity_id),
    do: identity_id in group_members(inventory, "identity", id)

  defp source?(_, _, _), do: false

  defp destination?(_, %{destination_kind: "endpoint", destination_id: id}, agent),
    do: id == agent

  defp destination?(inventory, %{destination_kind: "host_group", destination_id: id}, agent),
    do: agent in group_members(inventory, "host", id)

  defp destination?(_, _, _), do: false
end
