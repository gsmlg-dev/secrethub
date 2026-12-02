defmodule SecretHub.Shared.AccessAudit.Event do
  @moduledoc """
  Secret-free access observations. Producer assertions are validated at this
  boundary; Core supplies receive time and authenticates the producer.

  Schema version 1 covers static reads (ADR 0001) and is unchanged. Version 2 is
  the additive extension for Agent-scoped operations: the same envelope keys,
  limited to the host credential `credential_*` operations and the static
  `secret_write`/`secret_delete` operations, plus a few bounded reason codes.
  Version 3 carries only Kubernetes workload reads and their distinct identity.
  """

  alias SecretHub.Shared.Kubernetes.WorkloadRequest

  @required ~w(schema_version event_id producer_id producer_sequence request_id source phase
    observed_at identity_status attribution operation outcome reason_code cache_status)
  @optional ~w(attempt_id agent_id application_id secret_id secret_path secret_version duration_us
    policy_id policy_version core_event_id client_correlation_id)
  @workload_identity ~w(cluster_id node_uid kubernetes_namespace service_account_uid pod_uid)
  @workload_fields ~w(principal_type workload_binding_id) ++ @workload_identity
  @uuid_fields ~w(event_id producer_id request_id attempt_id application_id secret_id policy_id
    core_event_id client_correlation_id)
  @agent_phases ~w(admitted attempt release_intent response_sent response_failed rejected)
  @core_phases @agent_phases ++ ~w(core_decision core_access)
  @attempt_phases ~w(attempt core_decision core_access release_intent response_sent response_failed)
  @reasons ~w(none allowed permission_denied unauthorized invalid_request invalid_identity
    invalid_application invalid_principal invalid_revision invalid_path incompatible_version
    revoked disabled expired not_found secret_not_found core_unavailable authorization_unavailable
    audit_unavailable sealed timeout transport_error response_error internal_error unsupported_schema
    invalid_event event_conflict journal_full journal_corrupt proof_required proof_failed
    certificate_invalid connection_closed rate_limited)
  @v2_reasons @reasons ++ ~w(ambiguous read_only unconfirmed busy invalid_value conflict)
  @v3_reasons @reasons ++
                ~w(kubernetes_unavailable reviewer_unauthorized invalid_workload binding_denied
                   capability_unavailable projection_invalid projection_aborted)
  @v1_operations ~w(read invalid authenticate)
  @v2_operations ~w(credential_read credential_write credential_delete credential_list
    secret_write secret_delete)
  @max_integer 9_007_199_254_740_991
  @path ~r/\A[a-zA-Z0-9_-]+(?:[.\/][a-zA-Z0-9_-]+)*\z/
  @agent_id ~r/\A[a-zA-Z0-9_.:-]{1,128}\z/

  def max_event_bytes, do: 4096
  def max_batch_events, do: 100
  def max_batch_bytes, do: 131_072
  def reasons, do: @reasons
  def reasons(3), do: @v3_reasons
  def reasons(2), do: @v2_reasons
  def reasons(1), do: @reasons

  @doc "The schema version that carries an operation; Agent-scoped operations use version 2."
  def schema_version_for(operation) when operation in @v2_operations, do: 2
  def schema_version_for(_operation), do: 1

  @spec validate(term(), keyword()) :: {:ok, map()} | {:error, atom()}
  def validate(input, opts \\ [])

  def validate(input, opts) when is_map(input) and map_size(input) <= 34 do
    with {:ok, event} <- normalize_keys(input),
         true <- Enum.all?(@required, &Map.has_key?(event, &1)),
         true <- valid_schema?(event),
         true <- valid_fields?(event),
         true <- Keyword.get(opts, :source, event["source"]) == event["source"],
         true <- valid_phase?(event),
         true <- valid_identity?(event),
         {:ok, observed, _offset} <- DateTime.from_iso8601(event["observed_at"]) do
      normalized =
        Map.new(optional_fields(event["schema_version"]), &{&1, nil})
        |> Map.merge(event)
        |> Map.put("observed_at", DateTime.to_iso8601(observed))

      if byte_size(canonical(normalized)) <= max_event_bytes(),
        do: {:ok, normalized},
        else: {:error, :event_too_large}
    else
      _ -> {:error, :invalid_event}
    end
  end

  def validate(_, _), do: {:error, :invalid_event}

  @doc "Deterministic encoding of the flat, validated envelope."
  def canonical(event), do: event |> Enum.sort() |> Jason.OrderedObject.new() |> Jason.encode!()

  @doc "Omit invalid paths rather than copying arbitrary caller input into evidence."
  def safe_path(path) when is_binary(path) and byte_size(path) in 1..512 do
    if String.valid?(path) and Regex.match?(@path, path), do: path
  end

  def safe_path(_), do: nil

  def reason(value) when is_atom(value), do: value |> Atom.to_string() |> reason()
  def reason(value) when value in @reasons, do: value
  def reason(_), do: "internal_error"

  @doc "Maps an internal reason into the bounded vocabulary of a schema version."
  def reason(value, 1), do: reason(value)
  def reason(value, version) when is_atom(value), do: value |> Atom.to_string() |> reason(version)
  def reason(value, 2) when value in @v2_reasons, do: value
  def reason(value, 3) when value in @v3_reasons, do: value
  def reason(_, _), do: "internal_error"

  defp normalize_keys(input) do
    Enum.reduce_while(input, {:ok, %{}}, fn {key, value}, {:ok, acc} ->
      normalized = if is_atom(key), do: Atom.to_string(key), else: key

      if normalized in (@required ++ @optional ++ @workload_fields) and
           not Map.has_key?(acc, normalized) do
        {:cont, {:ok, Map.put(acc, normalized, value)}}
      else
        {:halt, {:error, :invalid_event}}
      end
    end)
  end

  defp valid_schema?(%{"schema_version" => 3, "principal_type" => "kubernetes_workload"}),
    do: true

  defp valid_schema?(%{"schema_version" => version} = event) when version in [1, 2],
    do: Enum.all?(@workload_fields, &(not Map.has_key?(event, &1)))

  defp valid_schema?(_), do: false

  defp optional_fields(3), do: @optional ++ @workload_fields
  defp optional_fields(_), do: @optional

  defp valid_fields?(event) do
    Enum.all?(@uuid_fields, &valid_uuid?(event[&1], &1 in ~w(event_id producer_id request_id))) and
      valid_numbers?(event) and valid_resource?(event) and valid_enums?(event) and
      is_binary(event["observed_at"]) and byte_size(event["observed_at"]) <= 40
  end

  defp valid_numbers?(event) do
    positive_integer?(event["producer_sequence"]) and
      optional_integer?(event["secret_version"], 1) and
      optional_integer?(event["policy_version"], 1) and
      optional_integer?(event["duration_us"], 0)
  end

  defp valid_resource?(event) do
    valid_agent_id?(event["agent_id"]) and
      (is_nil(event["secret_path"]) or safe_path(event["secret_path"]) == event["secret_path"])
  end

  defp valid_enums?(event) do
    event["source"] in ~w(agent core) and
      event["identity_status"] in ~w(verified unverified) and
      event["attribution"] in attribution(event["schema_version"]) and
      event["operation"] in operations(event["schema_version"]) and
      event["outcome"] in ~w(success denied error unknown) and
      event["reason_code"] in reasons(event["schema_version"]) and
      event["cache_status"] in cache_status(event["schema_version"])
  end

  defp operations(1), do: @v1_operations
  defp operations(2), do: @v2_operations
  defp operations(3), do: ["read"]

  defp attribution(3), do: ~w(agent_kubernetes none)
  defp attribution(_), do: ~w(core_certificate agent_certificate token none)

  defp cache_status(3), do: ["none"]
  defp cache_status(_), do: ~w(none miss hit validated invalidated)

  defp valid_phase?(%{"source" => source, "phase" => phase} = event) do
    allowed = if source == "agent", do: @agent_phases, else: @core_phases

    phase in allowed and
      (phase not in @attempt_phases or not is_nil(event["attempt_id"])) and
      phase_outcome?(phase, event["outcome"])
  end

  defp phase_outcome?(phase, outcome) when phase in ~w(admitted attempt release_intent),
    do: outcome == "unknown"

  defp phase_outcome?("core_access", outcome), do: outcome == "success"
  defp phase_outcome?("response_failed", outcome), do: outcome == "error"
  defp phase_outcome?("rejected", outcome), do: outcome in ~w(denied error)
  defp phase_outcome?("core_decision", outcome), do: outcome in ~w(success denied error)
  defp phase_outcome?("response_sent", _), do: true

  defp valid_identity?(%{"schema_version" => 3} = event), do: valid_workload_identity?(event)

  defp valid_identity?(event) do
    source_allowed =
      case event["source"] do
        "agent" -> event["attribution"] in ~w(agent_certificate none)
        "core" -> event["attribution"] in ~w(core_certificate token none)
      end

    identity_allowed =
      case event["identity_status"] do
        "verified" ->
          not is_nil(event["application_id"]) and
            event["attribution"] in ~w(core_certificate agent_certificate)

        "unverified" ->
          is_nil(event["application_id"]) and event["attribution"] in ~w(token none)
      end

    source_allowed and identity_allowed
  end

  defp valid_workload_identity?(
         %{
           "identity_status" => "verified",
           "attribution" => "agent_kubernetes"
         } = event
       ) do
    requires_binding =
      event["source"] == "core" and event["phase"] in ~w(core_decision core_access) and
        event["outcome"] == "success"

    is_nil(event["application_id"]) and valid_uuid?(event["cluster_id"], true) and
      valid_uuid?(event["workload_binding_id"], requires_binding) and
      WorkloadRequest.namespace?(event["kubernetes_namespace"]) and
      Enum.all?(~w(node_uid service_account_uid pod_uid), &WorkloadRequest.uid?(event[&1]))
  end

  defp valid_workload_identity?(
         %{"identity_status" => "unverified", "attribution" => "none"} =
           event
       ) do
    valid_phase =
      event["phase"] in ~w(admitted rejected) or
        (event["source"] == "core" and event["phase"] == "core_decision" and
           event["outcome"] in ~w(denied error))

    valid_phase and
      Enum.all?(~w(application_id workload_binding_id) ++ @workload_identity, &is_nil(event[&1]))
  end

  defp valid_workload_identity?(_), do: false

  defp valid_uuid?(nil, required), do: not required

  defp valid_uuid?(value, _) when is_binary(value) do
    case Ecto.UUID.cast(value) do
      {:ok, normalized} -> normalized == value
      :error -> false
    end
  end

  defp valid_uuid?(_, _), do: false
  defp positive_integer?(value), do: is_integer(value) and value in 1..@max_integer
  defp optional_integer?(nil, _), do: true
  defp optional_integer?(value, minimum), do: is_integer(value) and value in minimum..@max_integer
  defp valid_agent_id?(nil), do: true

  defp valid_agent_id?(value) when is_binary(value) and byte_size(value) <= 128,
    do: String.valid?(value) and Regex.match?(@agent_id, value)

  defp valid_agent_id?(_), do: false
end
