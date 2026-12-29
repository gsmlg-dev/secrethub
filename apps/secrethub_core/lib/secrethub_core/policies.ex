defmodule SecretHub.Core.Policies do
  @moduledoc """
  Policy management and evaluation module.

  Use create_runtime_policy/2 and update_runtime_policy/3 for typed runtime
  assignments. The compatibility APIs below also support legacy AppRole
  documents, whose operations and paths are separate from runtime grants.

  ## Runtime policy document

  Runtime conditions use UTC weekdays, dates and times. They are combined with AND.

  ```json
  {
    "version": "1.0",
    "allowed_secrets": ["prod.db.*", "prod.api.keys.*"],
    "allowed_operations": ["read"],
    "conditions": {
      "time_of_day": "09:00-17:00",
      "days_of_week": ["monday", "tuesday"]
    }
  }
  ```

  ## Policy Evaluation

  Policies are evaluated in order:
  1. Check if entity (agent/app) is bound to policy
  2. Match secret path against allowed_secrets patterns
  3. Verify operation is in allowed_operations
  4. Evaluate all supplied conditions. A matching deny takes precedence.

  ## Wildcard Patterns

  Secret paths support glob-style wildcards:
  - `prod.db.*` matches `prod.db.postgres`, `prod.db.mysql`, etc.
  - `prod.*.password` matches `prod.db.password`, `prod.api.password`, etc.
  - `*.password` matches `db.password`, while `**.password` also matches `prod.db.password`
  """

  require Logger
  import Bitwise
  import Ecto.Query

  alias Ecto.Changeset
  alias SecretHub.Core.{Audit, AuthorizationVersions, PolicyEvaluator, Repo}
  alias SecretHub.Shared.Schemas.Policy

  @doc """
  A read-only inventory for operator review. Emits only identifiers, scope and
  fixed validation messages. Legacy empty arrays retain their global semantics.
  Use AuthorizationVersions.report/0 separately to identify missing subjects.
  """
  def runtime_policy_inventory, do: runtime_policy_inventory(list_policies())

  def runtime_policy_inventory(policies) do
    for policy <- policies,
        scope = policy_scope(policy),
        errors = PolicyEvaluator.runtime_errors(policy.policy_document, policy.max_ttl_seconds),
        scope == :global or errors != [] do
      %{id: policy.id, scope: scope, errors: errors}
    end
  end

  defp policy_scope(%{bindings_detached: true}), do: :detached
  defp policy_scope(%{entity_bindings: []}), do: :global
  defp policy_scope(_), do: :bound

  @doc "Creates a typed policy with an explicit :global or :bound scope."
  def create_runtime_policy(attrs, opts) do
    authorization_write(fn ->
      with {:ok, changeset} <- runtime_changeset(%Policy{}, attrs, opts),
           {:ok, policy} <- Repo.insert(changeset) do
        audit_runtime_change(policy, "created")
      end
    end)
  end

  @doc """
  Edits a typed policy under the authorization epoch. The revision must be
  the one displayed by the editor. Removing the last binding requires
  :detached, which cannot become global through a subsequent edit.
  """
  def update_runtime_policy(id, attrs, opts) do
    authorization_write(fn ->
      with {:ok, current} <- current_runtime_policy(id, opts),
           {:ok, changeset} <- runtime_changeset(current, attrs, opts),
           {:ok, policy} <- Repo.update(changeset, returning: true) do
        audit_runtime_change(policy, "updated")
      end
    end)
  end

  @doc "Deletes the displayed revision only, recording the removal in the same transaction."
  def delete_runtime_policy(id, opts) do
    authorization_write(fn ->
      with {:ok, current} <- current_runtime_policy(id, opts),
           {:ok, policy} <- Repo.delete(current) do
        audit_runtime_change(policy, "deleted")
      end
    end)
  end

  defp current_runtime_policy(id, opts) do
    revision = opts[:expected_revision]

    case Repo.get(Policy, id) do
      nil -> {:error, :not_found}
      %Policy{cli_revision: ^revision} = policy -> {:ok, policy}
      _ -> {:error, :stale_policy}
    end
  end

  defp runtime_changeset(current, attrs, opts) do
    changeset =
      current
      |> Policy.changeset(attrs)
      |> Changeset.validate_required([:deny_policy])
      |> protect_workload_scoping()
      |> validate_runtime_document()

    bindings = Changeset.get_field(changeset, :entity_bindings)

    with true <- changeset.valid? || {:error, changeset},
         :ok <- validate_scope(current, opts[:scope], bindings),
         {:ok, subjects} <- resolve_subjects(bindings) do
      {:ok, Changeset.put_change(changeset, :entity_bindings, subjects)}
    end
  end

  defp validate_runtime_document(changeset) do
    document = Changeset.get_field(changeset, :policy_document)
    ttl = Changeset.get_field(changeset, :max_ttl_seconds)

    document
    |> PolicyEvaluator.runtime_errors(ttl)
    |> Enum.reduce(changeset, &Changeset.add_error(&2, :policy_document, &1))
  end

  defp validate_scope(_, :bound, [_ | _]), do: :ok

  defp validate_scope(policy, :global, []) do
    if policy_scope(policy) == :global, do: :ok, else: {:error, :invalid_scope}
  end

  defp validate_scope(%Policy{id: id} = policy, :detached, []) when not is_nil(id) do
    if policy_scope(policy) in [:bound, :detached], do: :ok, else: {:error, :invalid_scope}
  end

  defp validate_scope(_, _, _), do: {:error, :invalid_scope}

  defp resolve_subjects(bindings) do
    Enum.reduce_while(bindings, {:ok, []}, fn binding, {:ok, subjects} ->
      case AuthorizationVersions.resolve_binding(binding) do
        {:ok, subject} -> {:cont, {:ok, [subject | subjects]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, subjects} -> {:ok, subjects |> Enum.reverse() |> Enum.uniq()}
      error -> error
    end
  end

  defp audit_runtime_change(policy, action) do
    attrs = %{
      event_type: "policy.runtime_changed",
      actor_type: "admin",
      actor_id: "operator:policies",
      hash_version: 2,
      event_data: %{
        "action" => action,
        "policy_id" => policy.id,
        "revision" => policy.cli_revision,
        "scope" => Atom.to_string(policy_scope(policy)),
        "deny_policy" => policy.deny_policy,
        "entity_bindings_count" => length(policy.entity_bindings || [])
      }
    }

    case Audit.log_event(attrs) do
      {:ok, _} -> {:ok, policy}
      {:error, _} -> {:error, :audit_unavailable}
    end
  end

  # Compatibility writers support legacy AppRole paths and operators.
  # The management editor must use the explicit runtime APIs above.
  # Keep mutation snapshots behind the epoch lock; database triggers provide
  # the same ordering for direct SQL writers and atomically bump versions.
  def create_policy(attrs),
    do: authorization_write(fn -> create_policy_locked(normalize_binding_attrs(attrs)) end)

  def update_policy(id, attrs),
    do: authorization_write(fn -> update_policy_locked(id, normalize_binding_attrs(attrs)) end)

  def delete_policy(id), do: authorization_write(fn -> delete_policy_locked(id) end)

  def bind_policy_to_entity(id, entity),
    do: authorization_write(fn -> bind_policy_to_entity_locked(id, normalize_binding(entity)) end)

  def unbind_policy_from_entity(id, entity),
    do:
      authorization_write(fn ->
        unbind_policy_from_entity_locked(id, normalize_binding(entity))
      end)

  defp authorization_write(operation) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()

      case operation.() do
        {:ok, result} -> result
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp normalize_binding_attrs(attrs) do
    case Map.get(attrs, :entity_bindings) || Map.get(attrs, "entity_bindings") do
      bindings when is_list(bindings) ->
        key =
          if Map.has_key?(attrs, :entity_bindings), do: :entity_bindings, else: "entity_bindings"

        Map.put(attrs, key, Enum.map(bindings, &normalize_binding/1) |> Enum.uniq())

      _ ->
        attrs
    end
  end

  defp normalize_binding(binding) do
    case AuthorizationVersions.resolve_binding(binding) do
      {:ok, subject} ->
        subject

      {:error, reason} ->
        if Repo.get_by(SecretHub.Shared.Schemas.UpgradeGate, name: "typed_runtime_authorization"),
          do: Repo.rollback(reason),
          else: binding
    end
  end

  @spec create_policy(map()) :: {:ok, Policy.t()} | {:error, Ecto.Changeset.t()}
  defp create_policy_locked(attrs) do
    %Policy{}
    |> Policy.changeset(attrs)
    |> Repo.insert()
    |> case do
      {:ok, policy} = result ->
        Logger.info("Policy created", policy_id: policy.id, policy_name: policy.name)

        # Audit log the policy creation
        Audit.log_event(%{
          event_type: "policy.created",
          actor_type: "admin",
          actor_id: Map.get(attrs, :created_by, "system"),
          event_data: %{
            policy_id: policy.id,
            policy_name: policy.name,
            deny_policy: policy.deny_policy || false,
            entity_bindings_count: length(policy.entity_bindings || [])
          }
        })

        result

      {:error, changeset} = error ->
        Logger.error("Failed to create policy", errors: inspect(changeset.errors))
        error
    end
  end

  @spec update_policy(binary(), map()) :: {:ok, Policy.t()} | {:error, term()}
  defp update_policy_locked(policy_id, attrs) do
    case Repo.get(Policy, policy_id) do
      nil ->
        {:error, "Policy not found"}

      policy ->
        policy
        |> Policy.changeset(attrs)
        |> protect_workload_scoping()
        |> Repo.update()
        |> case do
          {:ok, policy} = result ->
            Logger.info("Policy updated", policy_id: policy.id)
            result

          error ->
            error
        end
    end
  end

  @spec delete_policy(binary()) :: {:ok, Policy.t()} | {:error, term()}
  defp delete_policy_locked(policy_id) do
    case Repo.get(Policy, policy_id) do
      nil ->
        {:error, "Policy not found"}

      policy ->
        Repo.delete(policy)
        |> case do
          {:ok, policy} = result ->
            Logger.info("Policy deleted", policy_id: policy.id)

            # Audit log the policy deletion
            Audit.log_event(%{
              event_type: "policy.deleted",
              actor_type: "admin",
              actor_id: "system",
              event_data: %{
                policy_id: policy.id,
                policy_name: policy.name
              }
            })

            result

          error ->
            error
        end
    end
  end

  @doc """
  Get a policy by ID.
  """
  @spec get_policy(binary()) :: {:ok, Policy.t()} | {:error, term()}
  def get_policy(policy_id) do
    case Repo.get(Policy, policy_id) do
      nil -> {:error, "Policy not found"}
      policy -> {:ok, policy}
    end
  end

  @doc """
  Get a policy by name.
  """
  @spec get_policy_by_name(String.t()) :: {:ok, Policy.t()} | {:error, term()}
  def get_policy_by_name(name) do
    case Repo.get_by(Policy, name: name) do
      nil -> {:error, "Policy not found"}
      policy -> {:ok, policy}
    end
  end

  @doc """
  List all policies with optional filtering.
  """
  @spec list_policies(map()) :: [Policy.t()]
  def list_policies(filters \\ %{}) do
    query = from(p in Policy, order_by: [desc: p.inserted_at])

    query =
      Enum.reduce(filters, query, fn
        {:search, term}, q ->
          search_term = "%#{term}%"
          where(q, [p], ilike(p.name, ^search_term) or ilike(p.description, ^search_term))

        {:entity_binding, entity_id}, q ->
          where(q, [p], ^entity_id in p.entity_bindings)

        _, q ->
          q
      end)

    Repo.all(query)
  end

  @spec bind_policy_to_entity(binary(), String.t()) :: {:ok, Policy.t()} | {:error, term()}
  defp bind_policy_to_entity_locked(policy_id, entity_id) do
    case Repo.get(Policy, policy_id) do
      nil ->
        {:error, "Policy not found"}

      policy ->
        current_bindings = policy.entity_bindings || []

        if entity_id in current_bindings do
          {:ok, policy}
        else
          new_bindings = [entity_id | current_bindings]

          policy
          |> Ecto.Changeset.change(entity_bindings: new_bindings)
          |> Repo.update()
        end
    end
  end

  @spec unbind_policy_from_entity(binary(), String.t()) :: {:ok, Policy.t()} | {:error, term()}
  defp unbind_policy_from_entity_locked(policy_id, entity_id) do
    case Repo.get(Policy, policy_id) do
      nil ->
        {:error, "Policy not found"}

      policy ->
        current_bindings = policy.entity_bindings || []
        new_bindings = Enum.reject(current_bindings, &(&1 == entity_id))

        policy
        |> Ecto.Changeset.change(entity_bindings: new_bindings)
        |> protect_workload_scoping()
        |> Repo.update()
    end
  end

  @doc """
  Evaluate if an entity has access to a secret based on policies.

  ## Parameters

  - `entity_id` - The ID of the entity (agent, app) requesting access
  - `secret_path` - The path of the secret being requested
  - `operation` - The operation being performed ("read", "write", "delete", "renew")
  - `context` - Additional context (IP address, time, etc.)

  ## Returns

  - `{:ok, policy}` - Access granted, returns the policy that allowed access
  - `{:error, reason}` - Access denied with reason

  ## Examples

      iex> evaluate_access("agent-001", "prod.db.postgres.password", "read", %{})
      {:ok, %Policy{name: "database-readonly"}}

      iex> evaluate_access("agent-001", "prod.api.keys.stripe", "read", %{})
      {:error, "No policy allows access"}
  """
  @spec evaluate_access(String.t(), String.t(), String.t(), map()) ::
          {:ok, Policy.t()} | {:error, String.t()}
  def evaluate_access(entity_id, secret_path, operation, context \\ %{})

  # The legacy evaluator does not verify a delegated host or Kubernetes identity.
  def evaluate_access("kubernetes_workload:" <> _id, _path, _operation, _context),
    do: {:error, "No policy allows access"}

  def evaluate_access(entity_id, secret_path, operation, context) do
    # Get all policies bound to this entity
    bindings =
      case SecretHub.Core.AuthorizationVersions.resolve_binding(entity_id) do
        {:ok, typed} -> Enum.uniq([entity_id, typed])
        {:error, :ambiguous_subject} -> []
        {:error, _} -> [entity_id]
      end

    policies =
      Repo.all(
        from(p in Policy, where: fragment("? && ?::varchar[]", p.entity_bindings, ^bindings))
      )

    Logger.debug("Evaluating access",
      entity_id: entity_id,
      secret_path: secret_path,
      operation: operation,
      policies_count: length(policies)
    )

    case evaluate_policies(policies, secret_path, operation, context) do
      {:ok, policy} ->
        Logger.info("Access granted",
          entity_id: entity_id,
          secret_path: secret_path,
          operation: operation,
          policy: policy.name
        )

        {:ok, policy}

      {:error, reason} ->
        Logger.warning("Access denied - no matching policy",
          entity_id: entity_id,
          secret_path: secret_path,
          operation: operation,
          reason: reason
        )

        {:error, reason}
    end
  end

  defp protect_workload_scoping(%Ecto.Changeset{data: policy} = changeset) do
    if Ecto.Changeset.get_change(changeset, :entity_bindings) == [] and
         Enum.any?(policy.entity_bindings, &match?("kubernetes_workload:" <> _, &1)) do
      Ecto.Changeset.add_error(
        changeset,
        :entity_bindings,
        "cannot make a workload policy global"
      )
    else
      changeset
    end
  end

  @doc """
  Evaluate a supplied set of policies against one or more candidate secret paths.

  Deny policies take precedence over allow policies. If any deny policy matches
  the requested path, operation, and conditions, access is rejected even when a
  separate allow policy also matches.
  """
  @spec evaluate_policies([Policy.t()], String.t() | [String.t()], String.t(), map()) ::
          {:ok, Policy.t()} | {:error, String.t()}
  def evaluate_policies(policies, secret_paths, operation, context \\ %{})
      when is_list(policies) do
    candidate_paths = List.wrap(secret_paths)

    cond do
      deny_policy =
          Enum.find(policies, &deny_policy_matches?(&1, candidate_paths, operation, context)) ->
        {:error, "Access explicitly denied by policy #{deny_policy.name}"}

      allow_policy =
          Enum.find(policies, &allow_policy_matches?(&1, candidate_paths, operation, context)) ->
        {:ok, allow_policy}

      true ->
        {:error, "No policy allows access to this secret"}
    end
  end

  @doc """
  Get all policies bound to an entity.
  """
  @spec get_entity_policies(String.t()) :: [Policy.t()]
  def get_entity_policies(entity_id) do
    list_policies(%{entity_binding: entity_id})
  end

  @doc """
  Get policy statistics.
  """
  @spec get_policy_stats() :: map()
  def get_policy_stats do
    total = Repo.aggregate(Policy, :count, :id)

    deny_policies =
      Repo.aggregate(from(p in Policy, where: p.deny_policy == true), :count, :id)

    %{
      total: total,
      allow_policies: total - deny_policies,
      deny_policies: deny_policies
    }
  end

  ## Private Functions

  defp deny_policy_matches?(%Policy{deny_policy: true} = policy, paths, operation, context) do
    policy_matches_any_path?(policy, paths, operation, context)
  end

  defp deny_policy_matches?(_policy, _paths, _operation, _context), do: false

  defp allow_policy_matches?(%Policy{deny_policy: true}, _paths, _operation, _context), do: false

  defp allow_policy_matches?(policy, paths, operation, context) do
    policy_matches_any_path?(policy, paths, operation, context)
  end

  defp policy_matches_any_path?(policy, paths, operation, context) do
    Enum.any?(paths, &matches_policy?(policy, &1, operation, context))
  end

  defp matches_policy?(policy, secret_path, operation, context) do
    doc = policy.policy_document || %{}

    # Check allowed_secrets patterns
    secret_matches? = matches_secret_pattern?(secret_path, doc["allowed_secrets"] || [])

    # Check allowed_operations
    operation_allowed? =
      operation in (doc["allowed_operations"] || ["read", "write", "delete", "renew"])

    # Check conditions
    conditions_met? = evaluate_conditions(doc["conditions"] || %{}, context)

    secret_matches? and operation_allowed? and conditions_met?
  end

  defp matches_secret_pattern?(_secret_path, []), do: false

  defp matches_secret_pattern?(secret_path, patterns) when is_list(patterns) do
    Enum.any?(patterns, fn pattern ->
      matches_glob_pattern?(secret_path, pattern)
    end)
  end

  defp matches_glob_pattern?(secret_path, pattern) do
    # Convert glob pattern to regex
    regex_pattern =
      pattern
      |> String.replace(".", "\\.")
      |> String.replace("*", ".*")
      |> then(&("^" <> &1 <> "$"))

    case Regex.compile(regex_pattern) do
      {:ok, regex} ->
        Regex.match?(regex, secret_path)

      {:error, _} ->
        # If regex compilation fails, fall back to exact match
        secret_path == pattern
    end
  end

  defp evaluate_conditions(conditions, context) when is_map(conditions) do
    Enum.all?(conditions, fn
      {"time_of_day", time_range} ->
        evaluate_time_condition(time_range, context)

      {"max_ttl", max_ttl_str} ->
        evaluate_ttl_condition(max_ttl_str, context)

      {"ip_ranges", ranges} ->
        evaluate_ip_condition(ranges, context)

      _ ->
        # Unknown condition types are ignored (fail-open for extensibility)
        true
    end)
  end

  defp evaluate_conditions(_, _), do: true

  defp evaluate_time_condition(time_range, _context) when is_binary(time_range) do
    # Parse time range like "09:00-17:00"
    case String.split(time_range, "-") do
      [start_time, end_time] ->
        current_time = Time.utc_now()

        with {:ok, start} <- Time.from_iso8601(start_time <> ":00"),
             {:ok, end_time} <- Time.from_iso8601(end_time <> ":00") do
          Time.compare(current_time, start) != :lt and Time.compare(current_time, end_time) != :gt
        else
          _ -> true
        end

      _ ->
        true
    end
  end

  defp evaluate_time_condition(_, _), do: true

  defp evaluate_ttl_condition(max_ttl_str, context) when is_binary(max_ttl_str) do
    # Parse max TTL (in seconds)
    requested_ttl = Map.get(context, :ttl, 0)
    max_ttl = String.to_integer(max_ttl_str)

    requested_ttl <= max_ttl
  rescue
    _ -> true
  end

  defp evaluate_ttl_condition(_, _), do: true

  defp evaluate_ip_condition(ranges, context) when is_list(ranges) do
    client_ip = Map.get(context, :ip_address)

    if client_ip do
      Enum.any?(ranges, fn range ->
        ip_in_range?(client_ip, range)
      end)
    else
      # No IP in context, allow
      true
    end
  end

  defp evaluate_ip_condition(_, _), do: true

  defp ip_in_range?(ip_str, range_str) do
    if String.contains?(range_str, "/") do
      [network_str, prefix_str] = String.split(range_str, "/")
      prefix_len = String.to_integer(prefix_str)

      with {:ok, ip_tuple} <- parse_ipv4(ip_str),
           {:ok, network_tuple} <- parse_ipv4(network_str) do
        mask = bsl(0xFFFFFFFF, 32 - prefix_len) |> band(0xFFFFFFFF)
        ip_int = ip_to_integer(ip_tuple)
        net_int = ip_to_integer(network_tuple)
        band(ip_int, mask) == band(net_int, mask)
      else
        _ -> false
      end
    else
      ip_str == range_str
    end
  rescue
    _ -> false
  end

  defp parse_ipv4(ip_str) do
    case String.split(ip_str, ".") do
      [a, b, c, d] ->
        octets = Enum.map([a, b, c, d], &String.to_integer/1)

        if Enum.all?(octets, &(&1 >= 0 and &1 <= 255)) do
          {:ok, List.to_tuple(octets)}
        else
          :error
        end

      _ ->
        :error
    end
  rescue
    _ -> :error
  end

  defp ip_to_integer({a, b, c, d}) do
    bsl(a, 24) ||| bsl(b, 16) ||| bsl(c, 8) ||| d
  end
end
