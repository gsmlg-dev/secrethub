defmodule SecretHub.Core.PolicyEvaluator do
  @moduledoc """
  Typed authorization and single-policy simulation for Core runtime requests.

  Existing decisions remain fail-closed. New runtime documents accept only
  conditions that Core can verify from its trusted subject/path/time context.
  Compatibility policies for AppRole are evaluated separately by Policies.
  """

  import Bitwise

  # Typed runtime operations. Credential operations are distinct grants: a
  # static `read` grant never implies credential writes, deletion or listing.
  @runtime_operations ~w(read generate renew revoke credential_read credential_write
    credential_delete credential_list secret_write secret_delete)

  @doc "Operations accepted in runtime policy documents."
  def runtime_operations, do: @runtime_operations

  @document_keys ~w(version allowed_operations allowed_secrets conditions)

  @doc """
  Returns redacted validation errors for runtime policy writes and inventory.

  Existing IP and TTL constraints are never silently erased. A request that
  cannot supply their trusted context still fails closed during evaluation.
  """
  def runtime_errors(document, max_ttl_seconds \\ nil)

  def runtime_errors(document, max_ttl_seconds) when is_map(document) do
    checks = [
      {document["version"] == "1.0", "requires document version 1.0"},
      {Map.keys(document) -- @document_keys == [], "contains unsupported document fields"},
      {valid_patterns?(document["allowed_secrets"]),
       "requires nonempty dot-delimited secret patterns"},
      {valid_operations?(document["allowed_operations"]), "requires valid runtime operations"},
      {valid_time_conditions?(Map.get(document, "conditions", %{})),
       "supports valid UTC time windows, dates and weekdays only"},
      {is_nil(max_ttl_seconds), "cannot verify a TTL limit on this runtime"}
    ]

    for {false, message} <- checks, do: message
  end

  def runtime_errors(_, _), do: ["must be a policy document"]

  defp valid_time_conditions?(conditions) when is_map(conditions) do
    Enum.all?(conditions, &valid_time_condition?/1)
  end

  defp valid_time_conditions?(_), do: false

  defp valid_patterns?([_ | _] = patterns),
    do: Enum.all?(patterns, &(valid_runtime_pattern?(&1) and byte_size(&1) <= 512))

  defp valid_patterns?(_), do: false

  defp valid_operations?([_ | _] = operations),
    do: Enum.all?(operations, &(&1 in @runtime_operations))

  defp valid_operations?(_), do: false

  @doc "Validates the single dot-delimited runtime resource namespace."
  def normalize_runtime_path(path) when is_binary(path) and byte_size(path) <= 512 do
    if Regex.match?(~r/\A[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\z/, path),
      do: {:ok, path},
      else: {:error, :invalid_path}
  end

  def normalize_runtime_path(_), do: {:error, :invalid_path}

  @doc "Evaluates stable runtime operations and every condition fail closed."
  def evaluate_runtime(%{bindings_detached: true}, _context), do: {:deny, :policy_denied}

  def evaluate_runtime(policy, context) when is_map(context) do
    doc = policy.policy_document

    with {:ok, _} <- normalize_runtime_path(context[:secret_path]),
         true <- context[:operation] in @runtime_operations,
         :ok <- validate_runtime_document(doc),
         true <- Enum.any?(doc["allowed_secrets"], &path_matches?(context[:secret_path], &1)),
         true <- context[:operation] in doc["allowed_operations"],
         :ok <- validate_runtime_conditions(Map.get(doc, "conditions", %{}), context),
         conditions = Map.get(doc, "conditions", %{}),
         true <- Enum.all?(conditions, &runtime_condition?(&1, context)),
         :ok <- validate_runtime_ttl(policy.max_ttl_seconds, context),
         true <- runtime_max_ttl?(policy.max_ttl_seconds, context) do
      if policy.deny_policy, do: {:deny, :explicit_deny}, else: {:allow, :policy_match}
    else
      {:error, :malformed_policy} -> {:deny, :malformed_policy}
      _ -> {:deny, :policy_denied}
    end
  rescue
    _ -> {:deny, :malformed_policy}
  end

  def evaluate_runtime(_, _), do: {:deny, :invalid_context}

  defp validate_runtime_document(doc) when is_map(doc) do
    patterns = doc["allowed_secrets"]
    operations = doc["allowed_operations"]

    # Preserve the existing empty-list behavior for stored legacy policies.
    if is_list(patterns) and Enum.all?(patterns, &valid_runtime_pattern?/1) and
         is_list(operations) and Enum.all?(operations, &(&1 in @runtime_operations)),
       do: :ok,
       else: {:error, :malformed_policy}
  end

  defp validate_runtime_document(_), do: {:error, :malformed_policy}

  @doc false
  def valid_runtime_pattern?(pattern) when is_binary(pattern) do
    Regex.match?(~r/\A(?:[a-zA-Z0-9_-]+|\*{1,2})(?:\.(?:[a-zA-Z0-9_-]+|\*{1,2}))*\z/, pattern)
  end

  def valid_runtime_pattern?(_), do: false

  defp validate_runtime_conditions(conditions, context) when is_map(conditions) do
    if Enum.all?(conditions, &valid_runtime_condition?(&1, context)),
      do: :ok,
      else: {:error, :malformed_policy}
  end

  defp validate_runtime_conditions(_, _), do: {:error, :malformed_policy}

  defp valid_runtime_condition?({"ip_ranges", ranges}, %{ip_address: ip})
       when is_list(ranges) and is_binary(ip) do
    match?({:ok, _}, parse_ip(ip)) and
      Enum.all?(ranges, fn range ->
        case is_binary(range) && parse_cidr(range) do
          {:ok, address, prefix} ->
            prefix >= 0 and prefix <= if(tuple_size(address) == 4, do: 32, else: 128)

          _ ->
            false
        end
      end)
  end

  defp valid_runtime_condition?({"max_ttl", ttl}, context) when is_binary(ttl) do
    case Integer.parse(ttl) do
      {limit, ""} -> valid_runtime_condition?({"max_ttl_seconds", limit}, context)
      _ -> false
    end
  end

  defp valid_runtime_condition?({"max_ttl_seconds", limit}, %{requested_ttl: requested}),
    do: is_integer(limit) and limit > 0 and is_integer(requested) and requested > 0

  defp valid_runtime_condition?(condition, %{timestamp: %DateTime{}}),
    do: valid_time_condition?(condition)

  defp valid_runtime_condition?(_, _), do: false

  defp valid_time_condition?({"time_of_day", range})
       when is_binary(range) do
    case String.split(range, "-") do
      [first, last] ->
        with {:ok, start_time} <- Time.from_iso8601(first <> ":00"),
             {:ok, end_time} <- Time.from_iso8601(last <> ":00") do
          Time.compare(start_time, end_time) != :gt
        else
          _ -> false
        end

      _ ->
        false
    end
  end

  defp valid_time_condition?({"date_range", range})
       when is_binary(range) do
    case String.split(range, ",") do
      [first, last] ->
        with {:ok, start_date} <- Date.from_iso8601(first),
             {:ok, end_date} <- Date.from_iso8601(last) do
          Date.compare(start_date, end_date) != :gt
        else
          _ -> false
        end

      _ ->
        false
    end
  end

  defp valid_time_condition?({"days_of_week", days})
       when is_list(days) and days != [],
       do: Enum.all?(days, &(&1 in ~w(monday tuesday wednesday thursday friday saturday sunday)))

  defp valid_time_condition?(_), do: false

  defp runtime_condition?({"ip_ranges", ranges}, %{ip_address: ip})
       when is_list(ranges) and is_binary(ip) do
    ip_in_ranges?(ip, ranges)
  end

  defp runtime_condition?({"time_of_day", range}, %{timestamp: %DateTime{} = timestamp})
       when is_binary(range) do
    case String.split(range, "-") do
      [first, last] ->
        with {:ok, start_time} <- Time.from_iso8601(first <> ":00"),
             {:ok, end_time} <- Time.from_iso8601(last <> ":00") do
          time = DateTime.to_time(timestamp)
          Time.compare(time, start_time) != :lt and Time.compare(time, end_time) != :gt
        else
          _ -> false
        end

      _ ->
        false
    end
  end

  defp runtime_condition?({"days_of_week", days}, %{timestamp: %DateTime{} = timestamp})
       when is_list(days) do
    Enum.all?(days, &(&1 in ~w(monday tuesday wednesday thursday friday saturday sunday))) and
      day_of_week_to_name(Date.day_of_week(DateTime.to_date(timestamp))) in days
  end

  defp runtime_condition?({"date_range", range}, %{timestamp: %DateTime{} = timestamp})
       when is_binary(range) do
    match?({:ok, _}, check_date_range(timestamp, range))
  end

  defp runtime_condition?({"max_ttl", ttl}, context) when is_binary(ttl) do
    case Integer.parse(ttl) do
      {limit, ""} -> runtime_max_ttl?(limit, context)
      _ -> false
    end
  end

  defp runtime_condition?({"max_ttl_seconds", ttl}, context), do: runtime_max_ttl?(ttl, context)
  defp runtime_condition?(_, _), do: false

  defp validate_runtime_ttl(nil, _), do: :ok

  defp validate_runtime_ttl(limit, context) do
    if valid_runtime_condition?({"max_ttl_seconds", limit}, context),
      do: :ok,
      else: {:error, :malformed_policy}
  end

  defp runtime_max_ttl?(nil, _), do: true

  defp runtime_max_ttl?(limit, %{requested_ttl: requested})
       when is_integer(limit) and limit > 0 and is_integer(requested) and requested > 0,
       do: requested <= limit

  defp runtime_max_ttl?(_, _), do: false

  @doc "Evaluates a single policy including its binding, using the same checks as runtime."
  def evaluate(policy, context), do: evaluate_bound(policy, runtime_context(context))

  @doc """
  Explains one policy. The caller still needs the full authorization decision
  for a live request, including competing grants, denies and identity checks.
  """
  def simulate(policy, context) do
    context = runtime_context(context)
    binding = check_entity_binding(policy, context)
    {decision, reason} = evaluate_bound(policy, context, binding)
    result = if decision == :allow, do: {:ok, reason}, else: {:error, reason}

    %{
      result: decision,
      reason: reason,
      steps: format_simulation_steps([{"Entity Binding", binding}, {"Runtime policy", result}]),
      policy_name: policy.name,
      evaluated_at: context.timestamp
    }
  end

  # Never let a browser-supplied IP or TTL make a policy appear usable on
  # a path where the trusted runtime does not supply those fields.
  defp runtime_context(context) do
    context
    |> Map.take([:entity_id, :secret_path, :operation, :timestamp])
    |> Map.put_new_lazy(:timestamp, &DateTime.utc_now/0)
  end

  defp evaluate_bound(policy, context),
    do: evaluate_bound(policy, context, check_entity_binding(policy, context))

  defp evaluate_bound(_, _, {:error, reason}), do: {:deny, reason}

  defp evaluate_bound(policy, context, {:ok, _}) do
    case evaluate_runtime(policy, context) do
      {:allow, :policy_match} ->
        {:allow, "All conditions satisfied"}

      {:deny, :explicit_deny} ->
        {:deny, "Explicit deny policy"}

      {:deny, :malformed_policy} ->
        {:deny, "Invalid runtime policy or unavailable condition context"}

      {:deny, _} ->
        {:deny, "Path, operation or condition does not match"}
    end
  end

  defp check_entity_binding(%{bindings_detached: true}, _context),
    do: {:error, "All entity bindings have been removed"}

  defp check_entity_binding(policy, context) do
    entity_id = Map.get(context, :entity_id)

    cond do
      policy.entity_bindings == [] ->
        {:ok, "No entity bindings (applies to all)"}

      is_list(policy.entity_bindings) and entity_id in policy.entity_bindings ->
        {:ok, "Entity #{entity_id} is bound to policy"}

      true ->
        {:error, "Entity #{entity_id} not bound to this policy"}
    end
  end

  ## Helper Functions

  defp path_matches?(secret_path, pattern) do
    # Convert glob pattern to regex
    # Supports: * (any segment), ** (any segments), exact match
    regex_pattern =
      ~r/(\*\*|\*)/
      |> Regex.split(pattern, include_captures: true)
      |> Enum.map_join(fn
        "**" -> ".*"
        "*" -> "[^.]+"
        literal -> Regex.escape(literal)
      end)
      |> then(&"^#{&1}$")

    Regex.match?(Regex.compile!(regex_pattern), secret_path)
  end

  defp check_date_range(timestamp, date_range) do
    # Format: "2024-01-01,2024-12-31"
    case String.split(date_range, ",") do
      [start_date_str, end_date_str] ->
        current_date = DateTime.to_date(timestamp)

        with {:ok, start_date} <- Date.from_iso8601(start_date_str),
             {:ok, end_date} <- Date.from_iso8601(end_date_str) do
          if Date.compare(current_date, start_date) in [:gt, :eq] &&
               Date.compare(current_date, end_date) in [:lt, :eq] do
            {:ok, "Current date within allowed range"}
          else
            {:error, "Current date #{current_date} outside range #{date_range}"}
          end
        else
          _ -> {:error, "Invalid date_range format: #{date_range}"}
        end

      _ ->
        {:error, "Invalid date_range format: #{date_range}"}
    end
  end

  defp day_of_week_to_name(1), do: "monday"
  defp day_of_week_to_name(2), do: "tuesday"
  defp day_of_week_to_name(3), do: "wednesday"
  defp day_of_week_to_name(4), do: "thursday"
  defp day_of_week_to_name(5), do: "friday"
  defp day_of_week_to_name(6), do: "saturday"
  defp day_of_week_to_name(7), do: "sunday"

  defp ip_in_ranges?(ip_address, ip_ranges) do
    Enum.any?(ip_ranges, fn range ->
      case parse_cidr(range) do
        {:ok, network, prefix_len} ->
          ip_in_cidr?(ip_address, network, prefix_len)

        {:error, _} ->
          # Try exact match
          ip_address == range
      end
    end)
  end

  defp parse_cidr(cidr) when is_binary(cidr) do
    case String.split(cidr, "/") do
      [ip, prefix] ->
        with {:ok, addr} <- parse_ip(ip),
             {prefix_len, ""} <- Integer.parse(prefix) do
          {:ok, addr, prefix_len}
        else
          _ -> {:error, :invalid_cidr}
        end

      [ip] ->
        # Single IP, treat as /32 (IPv4) or /128 (IPv6)
        with {:ok, addr} <- parse_ip(ip) do
          prefix_len = if tuple_size(addr) == 4, do: 32, else: 128
          {:ok, addr, prefix_len}
        end

      _ ->
        {:error, :invalid_cidr}
    end
  end

  defp parse_ip(ip_string) do
    ip_charlist = String.to_charlist(ip_string)

    case :inet.parse_address(ip_charlist) do
      {:ok, addr} -> {:ok, addr}
      {:error, _} -> {:error, :invalid_ip}
    end
  end

  defp ip_in_cidr?(ip_string, network, prefix_len) when is_binary(ip_string) do
    case parse_ip(ip_string) do
      {:ok, ip_addr} -> ip_in_cidr?(ip_addr, network, prefix_len)
      {:error, _} -> false
    end
  end

  defp ip_in_cidr?(ip_addr, network, prefix_len) when is_tuple(ip_addr) and is_tuple(network) do
    # Convert IP addresses to integers and compare with prefix mask
    ip_int = tuple_to_int(ip_addr)
    network_int = tuple_to_int(network)
    bits = tuple_size(network) * 8

    mask = bnot(bsl(1, bits - prefix_len) - 1)

    band(ip_int, mask) == band(network_int, mask)
  end

  defp tuple_to_int(ip_tuple) do
    ip_tuple
    |> Tuple.to_list()
    |> Enum.reduce(0, fn byte, acc -> bsl(acc, 8) + byte end)
  end

  defp format_simulation_steps(steps) do
    Enum.map(steps, fn {name, result} ->
      case result do
        {:ok, msg} -> %{step: name, result: :pass, message: msg}
        {:error, msg} -> %{step: name, result: :fail, message: msg}
      end
    end)
  end
end
