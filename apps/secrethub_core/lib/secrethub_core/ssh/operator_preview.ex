defmodule SecretHub.Core.SSH.OperatorPreview do
  @moduledoc """
  Project the effect of changing one SSH identity, including every scheduled
  allow/deny transition in the current inventory. Never truncate a preview.
  """

  alias SecretHub.Core.SSH.{Evaluator, Identities}
  alias SecretHub.Shared.SSH.Key

  # A page contains up to 21 identities. Bound both evaluation work while
  # holding the inventory lock and output before final wire-size validation.
  @max_rules 48
  @max_evaluations 120_000

  def build(before, updated, identity, now, trusted, live?) do
    rules = Evaluator.identity_rules(before, identity.id)

    with true <- identity.origin in ["agent", "external"],
         true <- length(identity.keys) in 1..48 and Enum.all?(identity.keys, &valid_key?/1),
         true <- length(rules) <= @max_rules,
         true <- Enum.all?(rules, &(Evaluator.rule_state(&1, now) != :invalid)),
         points = boundaries(rules, identity.keys, now),
         endpoints = Evaluator.candidate_endpoints(before, rules),
         true <- fits?(rules, endpoints, points),
         scope = %{before | rules: rules, endpoints: endpoints, identities: [identity]},
         changed = Enum.find(updated.identities, &(&1.id == identity.id)),
         periods = periods(scope, changed, now, points),
         true <- length(periods) + length(identity.keys) + 12 <= 64 do
      row(identity, scope, periods, points, now, trusted, live?)
    else
      _ ->
        %{
          id: identity.id,
          title: identity.id,
          state: "unavailable",
          facts: [["Review", "Full SSH preview unavailable. Review in Web Admin."]],
          actions: [],
          binding: before.revision,
          expires_at: nil
        }
    end
  end

  defp valid_key?(%{public_key: public_key, fingerprint: fp, generation: generation}) do
    generation > 0 and match?({:ok, %{fingerprint: ^fp}}, Key.decode_public(public_key))
  end

  defp fits?(rules, endpoints, points) do
    users = rules |> Enum.map(& &1.destination_user) |> Enum.uniq()

    length(endpoints) <= 48 and
      length(rules) * length(endpoints) * length(users) * (length(points) + 1) <= @max_evaluations
  end

  # Include transitions that mask each other (e.g. a deny becoming active
  # during another deny). Even if the net edges stay equal, a prior signature
  # may not survive that rule boundary or the end of a key's rotation grace.
  defp boundaries(rules, keys, now) do
    windows =
      Enum.flat_map(rules, fn rule ->
        {:ok, first, last} = Evaluator.window(rule[:starts_at], rule[:ends_at])
        [first, last]
      end)

    (windows ++ Enum.map(keys, & &1.not_after))
    |> Enum.filter(&(&1 && DateTime.after?(&1, now)))
    |> Enum.uniq()
    |> Enum.sort(DateTime)
  end

  # Policy is constant between boundaries, with inclusive starts and exclusive
  # ends. Merge adjacent periods of an unchanged edge, including across windows
  # for different destinations. A nil start represents "now" and stays stable.
  defp periods(before, changed, now, points) do
    after_inventory = %{before | identities: [changed]}

    Enum.zip([nil | points], points ++ [nil])
    |> Enum.flat_map(fn {first, last} ->
      diff = Evaluator.diff(before, after_inventory, first || now)

      for {direction, edges} <- diff,
          edge <- edges,
          do: {{direction, edge.destination_agent_id, edge.destination_user}, first, last}
    end)
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.reduce([], fn
      {key, first, last}, [{key, start, first} | rest] -> [{key, start, last} | rest]
      interval, acc -> [interval | acc]
    end)
    |> Enum.reverse()
  end

  defp row(identity, scope, periods, points, now, trusted, live?) do
    current = Enum.max_by(identity.keys, & &1.generation)
    valid = Identities.valid_keys(identity, now)
    {source, trust} = source(identity, trusted, live?)
    {action, impact} = impact(identity.status)

    actions =
      if identity.status == "active" or (trusted and current in valid), do: [action], else: []

    keys =
      for key <- identity.keys do
        validity = if key in valid, do: "valid", else: "expired"
        ["Key #{key.generation}", "#{key.fingerprint} (#{validity}, end: #{ends(key.not_after)})"]
      end

    facts =
      [
        ["Identity", identity.name],
        ["Origin", identity.origin],
        ["Source", source],
        ["Source trust", trust],
        ["Generation", to_string(current.generation)],
        ["Fingerprint", current.fingerprint],
        ["Inventory revision", to_string(scope.revision)],
        ["Impact", impact],
        [
          "Runtime",
          "Policy only. Login still requires a usable key, trusted source for Agent keys, target lookup, host trust and local account access. Runtime checks may change."
        ]
      ] ++ keys ++ effects(periods, scope.endpoints, live?)

    # Include rule state and versions independently from the displayed net
    # effect. No raw keys, transient 'now' or projected rotation date.
    binding = %{
      id: identity.id,
      action: action,
      revision: scope.revision,
      rules: Enum.map(scope.rules, &{&1, Evaluator.rule_state(&1, now)}),
      facts: facts,
      next_boundary: List.first(points)
    }

    %{
      id: identity.id,
      title: identity.name,
      state: identity.status,
      facts: facts,
      actions: actions,
      binding: binding,
      expires_at: binding.next_boundary
    }
  end

  defp source(%{origin: "external"}, _, _),
    do: {"External public key", "Owner-held key, no Agent trust check"}

  defp source(identity, trusted, live?) do
    source = "#{identity.local_username}@#{identity.agent_id} (uid #{identity.local_uid})"

    trust =
      cond do
        not trusted -> "Untrusted Agent, key lookup blocked"
        live?.(identity.agent_id, "ssh_signing_v1") -> "Trusted Agent, signing available now"
        true -> "Trusted Agent, signing unavailable now"
      end

    {source, trust}
  end

  defp impact("pending"),
    do:
      {"ssh.approve",
       "Enable the identity for matching policy, including future rules. This does not approve a single login."}

  defp impact("active"),
    do:
      {"ssh.retire",
       "Retire the identity and expire all generations. Existing connections are not terminated by this change."}

  defp effects(periods, endpoints, live?) do
    targets =
      periods
      |> Enum.map(fn {{_, id, _}, _, _} -> id end)
      |> Enum.uniq()
      |> Map.new(fn id ->
        endpoint = Enum.find(endpoints, &(&1.agent_id == id))
        lookup = if live?.(id, "ssh_lookup_v1"), do: "available", else: "unavailable"

        {id,
         "#{id} (#{Enum.join(endpoint.aliases, ", ")}):#{endpoint.port}, lookup #{lookup} now"}
      end)

    by_phase =
      Enum.group_by(periods, fn
        {{:gained, _, _}, nil, _} -> "Gained"
        {{:lost, _, _}, nil, _} -> "Lost"
        _ -> "Scheduled"
      end)

    Enum.flat_map(["Gained", "Lost", "Scheduled"], fn label ->
      entries = Map.get(by_phase, label, [])

      details =
        Enum.with_index(entries, 1)
        |> Enum.map(fn {{{direction, id, user}, first, last}, i} ->
          start = if first, do: DateTime.to_iso8601(first), else: "now"

          [
            "#{label} #{i}",
            "#{direction} #{user}@#{targets[id]}, from #{start}, end: #{ends(last)}"
          ]
        end)

      [[label, to_string(length(entries))] | details]
    end)
  end

  defp ends(nil), do: "no fixed end"
  defp ends(time), do: DateTime.to_iso8601(time) <> " (exclusive)"
end
