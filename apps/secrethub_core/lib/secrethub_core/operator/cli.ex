defmodule SecretHub.Core.Operator.CLI do
  @moduledoc """
  Mobile CLI Access projection. Row ids are for management. The separate
  polling credential, raw metadata and AppRole login identifiers stay private.
  """

  import Ecto.Query

  alias SecretHub.Core.Auth.{AppRole, CliAccess, CliGrant}
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.{CliAccessRequest, Role}

  @request_fields ~w(id user_code status role_id source_ip inserted_at expires_at approved_at
                    consumed_at revoked_at rejected_at approval_digest)a
  @default_operations ~w(read write delete renew)

  def list("roles", after_id, limit) do
    rows =
      CliGrant.eligible_roles()
      |> page(after_id, limit)
      |> Enum.map(fn role ->
        case CliGrant.snapshot(role) do
          {:ok, grant} -> role_row(grant)
          _ -> unavailable(role.id)
        end
      end)

    {:ok, rows}
  end

  def list(section, after_id, limit) when section in ["requests", "access"] do
    rows = section |> requests() |> page(after_id, limit) |> Enum.map(&request_row/1)
    {:ok, rows}
  end

  def list(_, _, _), do: {:error, :not_found}

  defp page(query, after_id, limit) do
    query = if after_id, do: where(query, [r], r.id > ^after_id), else: query
    Repo.all(from(r in query, order_by: r.id, limit: ^limit))
  end

  def fetch(section, id, lock?) do
    case Ecto.UUID.cast(id) do
      {:ok, ^id} -> fetch_row(section, id, lock?)
      _ -> {:error, :not_found}
    end
  end

  defp fetch_row("roles", id, lock?) do
    case CliGrant.by_ref(id, lock?) do
      {:ok, grant} -> {:ok, role_row(grant)}
      {:error, :preview_unavailable} -> {:ok, unavailable(id)}
      _ -> {:error, :not_found}
    end
  end

  defp fetch_row(section, id, lock?) when section in ["requests", "access"] do
    query = where(requests(section), [r], r.id == ^id)
    query = if lock?, do: lock(query, "FOR UPDATE"), else: query

    case Repo.one(query) do
      nil -> {:error, :not_found}
      request -> {:ok, request_row(request)}
    end
  end

  defp fetch_row(_, _, _), do: {:error, :not_found}

  defp requests(section) do
    now = DateTime.utc_now(:second)

    query =
      from(r in CliAccessRequest,
        select: {map(r, @request_fields), fragment("?->>'client_name'", r.metadata)}
      )

    case section do
      "requests" -> where(query, [r], r.status == :pending and r.expires_at > ^now)
      "access" -> where(query, [r], r.status != :pending or r.expires_at <= ^now)
    end
  end

  @doc "Apply a server-selected transition within the operator receipt transaction."
  def apply_action(action, id, role_ref, actor) do
    section = if action == "cli.revoke", do: "access", else: "requests"

    with true <- Repo.in_transaction?(),
         {:ok, row} <- fetch(section, id, true),
         true <- action in row.actions,
         {:ok, _} <- transition(action, id, role_ref, actor) do
      :ok
    else
      _ -> {:error, :conflict}
    end
  end

  defp transition("cli.approve", id, ref, actor) when is_binary(ref) do
    case fetch("roles", ref, true) do
      {:ok, %{state: "enabled"}} -> CliAccess.approve_mobile(id, ref, actor)
      _ -> {:error, :conflict}
    end
  end

  defp transition("cli.reject", id, nil, actor), do: CliAccess.reject_request(id, actor)
  defp transition("cli.revoke", id, nil, actor), do: CliAccess.revoke_request(id, actor)
  defp transition(_, _, _, _), do: {:error, :conflict}

  defp request_row({r, client}) do
    state = state(r)

    facts =
      [
        ["Verification code", r.user_code],
        ["Source IP", address(r.source_ip)],
        ["Client", "Self-reported: " <> client_name(client)],
        ["Requested", iso(r.inserted_at)],
        ["Claim deadline", iso(r.expires_at)],
        ["Claimed", if(r.consumed_at, do: iso(r.consumed_at), else: "no")]
      ] ++ timestamp_facts(r) ++ grant_facts(r)

    %{
      id: r.id,
      title: "CLI · " <> r.user_code,
      state: state,
      facts: facts,
      actions: actions(state),
      binding: {r.approval_digest, r.status},
      expires_at: if(state in ["pending", "approved"], do: r.expires_at)
    }
  end

  defp state(%{status: status} = r) when status in [:pending, :approved] do
    cond do
      not is_nil(r.consumed_at) -> "claimed"
      DateTime.compare(DateTime.utc_now(), r.expires_at) != :lt -> "expired"
      true -> Atom.to_string(status)
    end
  end

  defp state(%{status: :consumed}), do: "claimed"
  defp state(r), do: Atom.to_string(r.status)

  defp actions("pending"), do: ["cli.approve", "cli.reject"]
  defp actions(state) when state in ["approved", "claimed"], do: ["cli.revoke"]
  defp actions(_), do: []

  defp timestamp_facts(r) do
    for {label, time} <- [
          {"Approved", r.approved_at},
          {"Rejected", r.rejected_at},
          {"Revoked", r.revoked_at}
        ],
        time != nil,
        do: [label, iso(time)]
  end

  defp iso(time), do: DateTime.to_iso8601(time)

  defp address(ip) when is_binary(ip) do
    case :inet.parse_strict_address(String.to_charlist(ip)) do
      {:ok, addr} -> addr |> :inet.ntoa() |> to_string()
      _ -> "unknown"
    end
  end

  defp address(_), do: "unknown"

  defp client_name(value) when is_binary(value) do
    if Regex.match?(~r/\A[a-zA-Z0-9_.-]{1,128}\z/, value), do: value, else: "unknown"
  end

  defp client_name(_), do: "unknown"

  defp grant_facts(%{role_id: nil}), do: []

  defp grant_facts(r) do
    role = Repo.get_by(Role, role_id: r.role_id, auth_type: "approle")

    with %Role{enabled: true} <- role,
         {:ok, grant} <- CliGrant.snapshot(role),
         true <- is_nil(r.approval_digest) or grant.digest == r.approval_digest,
         %{state: "enabled", facts: facts} <- role_row(grant) do
      if r.approval_digest do
        facts
      else
        [["Role", role.role_name], ["Effect", "Web approval. Current policies apply on renewal."]]
      end
    else
      _ -> [["Role", "Changed or unavailable"], ["Effect", "Review in Web Admin"]]
    end
  end

  defp role_row(%{role: role, policies: policies, digest: digest}) do
    if Enum.all?(policies, &reviewable?/1) do
      facts =
        [
          ["Role", role.role_name],
          ["Token TTL", "#{AppRole.token_ttl_seconds()} seconds"],
          ["Renewable", "yes"],
          ["Scope", scope(policies)],
          ["Policy digest", digest]
        ] ++ Enum.flat_map(policies, &policy_facts/1)

      %{
        id: role.id,
        title: role.role_name,
        state: "enabled",
        facts: facts,
        actions: [],
        binding: digest,
        expires_at: nil
      }
    else
      unavailable(role.id)
    end
  end

  defp scope([]), do: "No attached policies. No secret access."

  defp scope(_) do
    "Secret data and metadata only. read includes versions and metadata, create also updates, " <>
      "delete removes data. Dot and slash paths match. Deny takes precedence. " <>
      "Times are UTC. IP checks use the immediate peer. Token renewal is independent of path rules."
  end

  defp unavailable(id) do
    %{
      id: id,
      title: "Review in Web Admin",
      state: "unavailable",
      actions: [],
      facts: [["Effect", "Policy scope cannot be verified"]],
      binding: nil,
      expires_at: nil
    }
  end

  defp policy_facts(p) do
    doc = p.policy_document

    [
      ["Policy", p.name],
      ["Effect", if(p.deny_policy, do: "deny", else: "allow")],
      ["Scope", Jason.encode!(doc["allowed_secrets"])],
      ["Operations", Jason.encode!(doc["allowed_operations"] || @default_operations)],
      ["Conditions", Jason.encode!(doc["conditions"] || %{})]
    ]
  end

  # Only display conditions that the Vault policy evaluator enforces.
  # Reject arbitrary extra metadata and regex syntax in path globs.
  defp reviewable?(p) do
    doc = p.policy_document
    conditions = Map.get(doc, "conditions", %{})

    strings?(doc["allowed_secrets"], ~r/\A[A-Za-z0-9_.*:\/-]{1,512}\z/) and
      Enum.all?(doc["allowed_secrets"], &canonical_pattern?/1) and
      strings?(Map.get(doc, "allowed_operations", @default_operations), ~r/\A[a-z_]{1,32}\z/) and
      is_map(conditions) and Enum.all?(conditions, &condition?/1)
  end

  # The HTTP evaluator compares all-dot or all-slash paths and their Vault
  # prefixed forms. A mixed separator pattern could hide a non-matching deny.
  defp canonical_pattern?("secret/data/" <> path), do: one_separator?(path)
  defp canonical_pattern?("secret/metadata/" <> path), do: one_separator?(path)
  defp canonical_pattern?(path), do: one_separator?(path)

  defp one_separator?(path),
    do: not (String.contains?(path, ".") and String.contains?(path, "/"))

  defp strings?(items, pattern) do
    is_list(items) and Enum.all?(items, &(is_binary(&1) and Regex.match?(pattern, &1)))
  end

  defp condition?({"time_of_day", value}) when is_binary(value),
    do: Regex.match?(~r/\A(?:[01]\d|2[0-3]):[0-5]\d-(?:[01]\d|2[0-3]):[0-5]\d\z/, value)

  defp condition?({"ip_ranges", ranges}) when is_list(ranges) do
    Enum.all?(ranges, fn value ->
      is_binary(value) and Regex.match?(~r/\A[0-9.]+(?:\/(?:[0-9]|[12]\d|3[0-2]))?\z/, value) and
        address(hd(String.split(value, "/"))) != "unknown"
    end)
  end

  defp condition?(_), do: false
end
