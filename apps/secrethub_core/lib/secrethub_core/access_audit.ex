defmodule SecretHub.Core.AccessAudit do
  @moduledoc """
  Checked, idempotent access observations and transactional request projections.

  Every returned acknowledgement follows the enclosing database commit. Application
  attribution from Agents remains explicitly Agent-attested. A Core grant alone
  never counts as delivery. Retention requires explicit manual opt-in; minimal
  signed checkpoints and replay tombstones survive expiration.
  """
  import Ecto.Query

  alias SecretHub.Core.AccessAudit.{
    Batch,
    Observation,
    Producer,
    Queries,
    Rebuild,
    Request,
    Retention
  }

  alias SecretHub.Core.{Agents, Audit, CredentialTimings, Repo}
  alias SecretHub.Shared.AccessAudit.Event

  @core_producer "00000000-0000-4000-8000-000000000001"
  @lock "secrethub:access-audit:v1"
  @workload_identity_fields ~w(principal_type workload_binding_id cluster_id node_uid
    kubernetes_namespace service_account_uid pod_uid)a

  defdelegate requests(filters \\ %{}), to: Queries
  defdelegate summary(filters \\ %{}), to: Queries
  defdelegate applications(filters \\ %{}), to: Queries
  defdelegate secrets(filters \\ %{}), to: Queries
  defdelegate reasons(filters \\ %{}), to: Queries
  defdelegate time_buckets(filters \\ %{}), to: Queries
  defdelegate timeline(namespace, request_id), to: Retention
  defdelegate health(), to: Queries

  @doc "Finite retention targets, disabled by default. No automatic scheduler."
  defdelegate retention_policy(opts \\ []), to: Retention, as: :policy
  defdelegate prune(opts \\ []), to: Retention

  @doc "Rebuild one retained request projection from its immutable observations."
  defdelegate rebuild_request(namespace, request_id), to: Rebuild

  @doc "Check that workload audit ingestion can persist its request projection."
  def workload_schema_ready? do
    case Repo.query(
           """
           SELECT EXISTS (
             SELECT 1 FROM pg_attribute
             WHERE attrelid = to_regclass('access_audit_requests')
               AND attname = 'principal_type' AND NOT attisdropped
           )
           """,
           [],
           timeout: 2_000
         ) do
      {:ok, %{rows: [[true]]}} -> true
      _ -> false
    end
  rescue
    _ in [Postgrex.Error, DBConnection.ConnectionError] -> false
  catch
    :exit, _ -> false
  end

  @doc "Validate and atomically ingest an authenticated Agent's bounded batch."
  def ingest(identity, events, health \\ nil)

  def ingest(%{agent_id: agent_id, certificate_id: certificate_id}, events, health)
      when is_binary(agent_id) and byte_size(agent_id) in 1..128 and is_binary(certificate_id) do
    with :ok <- Agents.authorize_runtime(agent_id, certificate_id),
         {:ok, status} <- validate_health(health),
         {:ok, normalized} <- validate_batch(events, agent_id, status) do
      safe_transaction(fn -> ingest_locked!(agent_id, certificate_id, normalized, status) end)
    else
      {:error, _} = error -> error
    end
  rescue
    _ in [Postgrex.Error, DBConnection.ConnectionError] -> {:error, :storage_unavailable}
  catch
    :exit, _ -> {:error, :storage_unavailable}
  end

  def ingest(_, _, _), do: {:error, :unauthorized}

  def record_health(identity, status), do: ingest(identity, [], status)

  defp ingest_locked!(agent_id, certificate_id, events, status) do
    ns = namespace(agent_id)
    lock!(ns)
    # A batch queued before revocation must recheck after acquiring the lock.
    case Agents.authorize_runtime(agent_id, certificate_id) do
      :ok -> :ok
      {:error, _} -> Repo.rollback(:unauthorized)
    end

    {fresh, duplicates} = Batch.classify!(ns, events)

    if status do
      checked_insert!(
        "access_audit_agent_health",
        [%{agent_id: agent_id, status: status, received_at: DateTime.utc_now()}],
        on_conflict: {:replace, [:status, :received_at]},
        conflict_target: [:agent_id]
      )
    end

    persist_rows!(ns, Enum.map(fresh, &observation(ns, &1)))
    %{accepted: Enum.map(fresh, fn {event, _} -> event["event_id"] end), duplicates: duplicates}
  end

  @doc "Record a trusted server observation with generated identity and a locked persistent sequence."
  def record_core(attrs) when is_map(attrs) do
    safe_transaction(fn ->
      {ns, event} = prepare_core!(attrs)
      row = classify_core!(ns, event)
      [record] = persist_rows!(ns, [row])
      record
    end)
  end

  def record_core(_), do: {:error, :invalid_event}

  @doc false
  # Only HostCredentials calls this inside its read transaction. Persist the
  # signed grant before invoking the effect. Keep both sequence allocations
  # under the same namespace lock, and update the producer and projection once.
  # The read callback must not append other observations in this namespace.
  def with_credential_read!(
        %{operation: "credential_read", phase: "core_decision", outcome: "success"} = grant,
        read
      )
      when is_function(read, 1) do
    true = Repo.in_transaction?()

    {decision, access_id, prior} = read_observation!(fn -> start_read!(grant) end)

    {access, operation, result} = read.(decision)

    read_observation!(fn ->
      finish_read!(decision, Map.put(access, :event_id, access_id), operation, prior)
    end)

    result
  end

  defp start_read!(grant) do
    {ns, event} = prepare_core!(grant)
    access_id = Ecto.UUID.generate()
    count = Batch.reserve_read!(ns, event, access_id)
    prior = if count == 0, do: %{}, else: history(ns, [event["request_id"]])
    row = observation(ns, {event, Event.canonical(event)})
    [record] = append_rows!([row], [])
    {record, access_id, prior}
  end

  defp read_observation!(fun) do
    CredentialTimings.measure(:observation, fn ->
      case safe_transaction(fun) do
        {:ok, value} -> value
        {:error, _} -> Repo.rollback(:audit_unavailable)
      end
    end)
  end

  defp finish_read!(
         decision,
         %{phase: "core_access", operation: "credential_read"} = access,
         %{event_type: "host_credential.read"} = operation,
         prior
       ) do
    ns = decision.namespace

    unless namespace(access.agent_id) == ns and access.request_id == decision.request_id and
             access.attempt_id == decision.envelope["attempt_id"] and
             access.core_event_id == decision.event_id,
           do: Repo.rollback(:invalid_event)

    event = core_event!(string_keys!(access), decision.producer_sequence + 1)
    row = observation(ns, {event, Event.canonical(event)})
    update_producers!([decision, row])
    write_projections!(ns, [{decision.request_id, [decision, row]}], prior)
    append_rows!([row], [operation])
    :ok
  end

  defp prepare_core!(attrs) do
    attrs = string_keys!(attrs)
    ns = namespace(attrs["agent_id"])
    lock!(ns)
    producer = Repo.get_by(Producer, namespace: ns, producer_id: @core_producer)
    sequence = if producer, do: producer.last_sequence + 1, else: 1
    {ns, core_event!(attrs, sequence)}
  end

  defp core_event!(attrs, sequence) do
    event =
      attrs
      |> Map.put("source", "core")
      |> Map.put("producer_id", @core_producer)
      |> Map.put("producer_sequence", sequence)
      |> Map.put_new("schema_version", 1)
      |> default("event_id", Ecto.UUID.generate())
      |> default("request_id", Ecto.UUID.generate())
      |> default("attempt_id", Ecto.UUID.generate())
      |> default("observed_at", DateTime.to_iso8601(DateTime.utc_now()))
      |> Map.put_new("phase", "core_decision")
      |> Map.put_new("identity_status", "unverified")
      |> Map.put_new("attribution", "none")
      |> Map.put_new("operation", "read")
      |> Map.put_new("outcome", "error")
      |> Map.put_new("reason_code", "internal_error")
      |> Map.put_new("cache_status", "none")

    case Event.validate(event, source: "core") do
      {:ok, normalized} -> normalized
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  defp classify_core!(ns, event) do
    case Batch.classify!(ns, [event]) do
      {[fresh], []} ->
        observation(ns, fresh)

      # The Core always assigns its next sequence under the namespace lock.
      # A duplicate on that sequence implies inconsistent producer state.
      _ ->
        Repo.rollback(:event_conflict)
    end
  end

  defp validate_batch([], _, health) when is_map(health), do: {:ok, []}

  defp validate_batch(events, agent_id, _) when is_list(events) and length(events) in 1..100 do
    with :ok <- validate_batch_size(events),
         {:ok, normalized} <- validate_events(events, agent_id),
         :ok <- validate_workload_batch_size(normalized) do
      {:ok, normalized}
    end
  rescue
    _ in [Protocol.UndefinedError, Jason.EncodeError] -> {:error, :invalid_batch}
  end

  defp validate_batch(_, _, _), do: {:error, :invalid_batch}

  defp validate_workload_batch_size(events) do
    if Enum.any?(events, &(&1["schema_version"] == 3)), do: validate_batch_size(events), else: :ok
  end

  defp validate_batch_size(events) do
    if byte_size(Jason.encode!(events)) > Event.max_batch_bytes(),
      do: {:error, :batch_too_large},
      else: :ok
  end

  defp validate_events(events, agent_id) do
    Enum.reduce_while(events, {:ok, []}, fn event, {:ok, acc} ->
      case bind_event(event, agent_id) do
        {:ok, bound} -> {:cont, {:ok, [bound | acc]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, events} -> {:ok, Enum.reverse(events)}
      error -> error
    end
  end

  defp bind_event(event, agent_id) do
    with {:ok, normalized} <- Event.validate(event, source: "agent"),
         true <- normalized["producer_id"] != @core_producer,
         true <- normalized["agent_id"] in [nil, agent_id] do
      Event.validate(Map.put(normalized, "agent_id", agent_id), source: "agent")
    else
      false -> {:error, :invalid_provenance}
      {:error, _} = error -> error
    end
  end

  defp validate_health(nil), do: {:ok, nil}

  defp validate_health(status) when is_map(status) do
    keys = ~w(pending_events pending_bytes quarantined_events oldest_pending_at journal_status)
    numeric = ~w(pending_events pending_bytes quarantined_events)

    optional = ~w(oldest_pending_age_ms)

    if Enum.all?(keys, &Map.has_key?(status, &1)) and
         Enum.all?(Map.keys(status), &(&1 in (keys ++ optional))) and
         health_time?(status["oldest_pending_at"]) and
         health_optional_number?(status["oldest_pending_age_ms"]) and
         Enum.all?(numeric, &health_number?(status[&1])) and
         status["journal_status"] in ~w(healthy audit_unavailable journal_full journal_corrupt quarantined unsupported) do
      {:ok, status}
    else
      {:error, :invalid_health}
    end
  end

  defp validate_health(_), do: {:error, :invalid_health}

  defp health_time?(nil), do: true

  defp health_time?(time) when is_binary(time) and byte_size(time) <= 40,
    do: match?({:ok, _, _}, DateTime.from_iso8601(time))

  defp health_time?(_), do: false
  defp health_optional_number?(nil), do: true
  defp health_optional_number?(value), do: health_number?(value)
  defp health_number?(value), do: is_integer(value) and value in 0..9_007_199_254_740_991

  defp persist_rows!(_ns, []), do: []

  defp persist_rows!(ns, rows) do
    update_producers!(rows)
    project!(ns, rows)
    append_rows!(rows, [])
  end

  defp append_rows!(rows, operations) do
    attrs = Enum.map(rows, &signed_attrs/1) ++ operations
    logs = CredentialTimings.measure(:chain, fn -> append!(attrs) end)

    linked =
      Enum.zip_with(rows, logs, fn row, log ->
        Map.merge(row, %{audit_log_id: log.id, audit_log_timestamp: log.timestamp})
      end)

    checked_insert!(Observation, linked, returning: true)
  end

  defp append!(attrs) do
    case Audit.log_events(attrs) do
      {:ok, logs} -> logs
      {:error, _} -> Repo.rollback(:audit_unavailable)
    end
  end

  defp observation(ns, {event, canonical}) do
    {:ok, observed_at, _} = DateTime.from_iso8601(event["observed_at"])

    %{
      namespace: ns,
      event_id: event["event_id"],
      producer_id: event["producer_id"],
      producer_sequence: event["producer_sequence"],
      request_id: event["request_id"],
      envelope: event,
      canonical: canonical,
      observed_at: DateTime.from_unix!(DateTime.to_unix(observed_at, :microsecond), :microsecond),
      received_at: DateTime.utc_now()
    }
  end

  defp signed_attrs(row) do
    event = row.envelope

    evidence = %{
      "namespace" => row.namespace,
      "received_at" => DateTime.to_iso8601(row.received_at),
      "envelope" => event
    }

    %{
      event_type: "access.observed",
      hash_version: 2,
      actor_type: event["source"],
      actor_id: event["agent_id"] || "core",
      secret_id: event["secret_id"],
      access_granted: event["outcome"] == "success",
      correlation_id: row.request_id,
      event_data: %{"access_audit" => evidence}
    }
  end

  defp checked_insert!(schema, rows, opts) do
    count = length(rows)

    case Repo.insert_all(schema, rows, opts) do
      {^count, returned} -> returned
      _ -> Repo.rollback(:audit_unavailable)
    end
  end

  defp update_producers!(rows) do
    attrs =
      rows
      |> Enum.group_by(& &1.producer_id)
      |> Enum.map(fn {producer, observations} ->
        last = List.last(observations)

        %{
          namespace: last.namespace,
          producer_id: producer,
          last_sequence: Enum.max(Enum.map(observations, & &1.producer_sequence)),
          event_count: length(observations),
          last_received_at: last.received_at,
          last_observed_at: Enum.max(Enum.map(observations, & &1.observed_at), DateTime)
        }
      end)

    query =
      from(p in Producer,
        update: [
          set: [
            last_sequence: fragment("GREATEST(?, EXCLUDED.last_sequence)", p.last_sequence),
            last_observed_at:
              fragment("GREATEST(?, EXCLUDED.last_observed_at)", p.last_observed_at),
            last_received_at: fragment("EXCLUDED.last_received_at"),
            event_count: fragment("? + EXCLUDED.event_count", p.event_count)
          ]
        ]
      )

    checked_insert!(Producer, attrs,
      on_conflict: query,
      conflict_target: [:namespace, :producer_id]
    )
  end

  @doc false
  def project_retained!(ns, request_id), do: project_group!(ns, [{request_id, []}])

  defp project!(ns, rows) do
    rows
    |> Enum.group_by(& &1.request_id)
    |> Enum.chunk_every(8)
    |> Enum.each(&project_group!(ns, &1))
  end

  # Use the same order as the persisted timeline. Limit simultaneous history
  # materialization to eight bounded requests, including in mixed v1/v3 batches.
  defp project_group!(ns, group) do
    ids = Enum.map(group, &elem(&1, 0))
    write_projections!(ns, group, history(ns, ids))
  end

  defp history(ns, ids) do
    limit = length(ids) * Batch.max_request_observations() + 1

    from(e in Observation,
      where: e.namespace == ^ns and e.request_id in ^ids,
      select: map(e, [:request_id, :observed_at, :received_at, :envelope]),
      limit: ^limit
    )
    |> Repo.all()
    |> Enum.group_by(& &1.request_id)
  end

  defp write_projections!(ns, group, existing) do
    group
    |> Enum.map(fn {id, fresh} ->
      events = fresh ++ Map.get(existing, id, [])

      if length(events) not in 1..Batch.max_request_observations(),
        do: Repo.rollback(:request_limit_exceeded)

      projection_attrs(ns, id, Enum.sort_by(events, &event_order/1))
    end)
    # Older deployments lack the workload columns. Only write those fields
    # for requests that have workload observations.
    |> Enum.group_by(&Map.has_key?(&1, :principal_type))
    |> Enum.each(fn {_, [first | _] = attrs} ->
      checked_insert!(Request, attrs,
        on_conflict: {:replace, Map.keys(first) -- [:namespace, :request_id]},
        conflict_target: [:namespace, :request_id]
      )
    end)
  end

  defp event_order(row) do
    {DateTime.to_unix(row.observed_at, :microsecond), row.envelope["producer_sequence"],
     row.envelope["event_id"]}
  end

  defp projection_attrs(ns, request_id, observations) do
    events = Enum.map(observations, & &1.envelope)
    core = core_decision(events)
    delivery = delivery_observation(events)
    identity = request_identity(events)
    resource = request_resource(events)
    incomplete = is_nil(delivery) or delivery["outcome"] == "unknown"
    outcome = if incomplete, do: "incomplete", else: delivery["outcome"]

    attrs = %{
      namespace: ns,
      request_id: request_id,
      agent_id: identity["agent_id"],
      application_id:
        if(identity["identity_status"] == "verified", do: identity["application_id"]),
      identity_status: identity["identity_status"],
      attribution: identity["attribution"],
      secret_id: resource["secret_id"],
      secret_path: resource["secret_path"],
      operation: resource["operation"],
      started_at: hd(observations).observed_at,
      last_observed_at: List.last(observations).observed_at,
      last_received_at:
        Enum.max_by(observations, &DateTime.to_unix(&1.received_at, :microsecond)).received_at,
      outcome: outcome,
      reason_code: request_reason(delivery, core, events),
      attempts: request_attempts(events),
      incomplete: incomplete,
      contradictory: contradictory?(events, delivery, outcome),
      core_outcome: field_or_nil(core, "outcome"),
      core_reason_code: field_or_nil(core, "reason_code"),
      delivery_outcome: field_or_nil(delivery, "outcome"),
      cache_status: cache_status(delivery, events)
    }

    Map.merge(attrs, workload_projection(identity, core, events))
  end

  defp workload_projection(%{"schema_version" => 3} = identity, core, events) do
    fields = Map.new(@workload_identity_fields, &{&1, identity[Atom.to_string(&1)]})

    # The durable Core observation is authoritative for resolution. An Agent
    # assertion can be retained before or without that observation arriving.
    binding =
      case core do
        %{"schema_version" => 3, "identity_status" => "verified", "workload_binding_id" => id} ->
          id

        _ ->
          nil
      end

    correlation =
      field_or_nil(core, "client_correlation_id") ||
        Enum.find_value(events, & &1["client_correlation_id"])

    Map.merge(fields, %{workload_binding_id: binding, client_correlation_id: correlation})
  end

  defp workload_projection(_, _, events) do
    if Enum.any?(events, &(&1["schema_version"] == 3)),
      do: Map.new([:client_correlation_id | @workload_identity_fields], &{&1, nil}),
      else: %{}
  end

  defp core_decision(events) do
    events
    |> Enum.filter(&(&1["source"] == "core" and &1["phase"] in ["core_decision", "core_access"]))
    |> Enum.max_by(&{&1["producer_sequence"], &1["event_id"]}, fn -> nil end)
  end

  defp delivery_observation(events) do
    events
    |> Enum.filter(&(&1["phase"] in ["response_sent", "response_failed", "rejected"]))
    |> Enum.max_by(
      &{if(&1["source"] == "agent", do: 1, else: 0), &1["producer_sequence"], &1["event_id"]},
      fn -> nil end
    )
  end

  defp request_identity(events) do
    Enum.find(
      events,
      &(&1["attribution"] == "core_certificate" and &1["identity_status"] == "verified")
    ) ||
      Enum.find(
        events,
        &(&1["attribution"] == "agent_certificate" and &1["identity_status"] == "verified")
      ) ||
      Enum.find(
        events,
        &(&1["source"] == "core" and &1["attribution"] == "agent_kubernetes")
      ) ||
      Enum.find(events, &(&1["attribution"] == "agent_kubernetes")) ||
      hd(events)
  end

  defp request_resource(events) do
    Enum.find(events, &(&1["source"] == "core" and not is_nil(&1["secret_path"]))) ||
      Enum.find(events, &(not is_nil(&1["secret_path"]))) || hd(events)
  end

  defp request_attempts(events) do
    events
    |> Enum.filter(&(&1["phase"] in ["attempt", "core_decision", "core_access"]))
    |> Enum.map(& &1["attempt_id"])
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq()
    |> length()
  end

  defp contradictory?(events, delivery, outcome) do
    denied_same_attempt?(events, delivery, outcome) or
      conflicting_field?(events, "application_id") or
      conflicting_field?(events, "secret_id") or
      conflicting_field?(events, "secret_path") or
      conflicting_field?(Enum.filter(events, &(&1["source"] == "agent")), "producer_id") or
      contradictory_workload?(events)
  end

  defp contradictory_workload?(events) do
    {workload, historical} = Enum.split_with(events, &(&1["schema_version"] == 3))

    workload != [] and
      (historical != [] or
         Enum.any?([:client_correlation_id | @workload_identity_fields], fn field ->
           conflicting_field?(workload, Atom.to_string(field))
         end))
  end

  defp denied_same_attempt?(_, nil, _), do: false
  defp denied_same_attempt?(_events, _delivery, outcome) when outcome != "success", do: false

  defp denied_same_attempt?(events, delivery, "success") do
    Enum.any?(
      events,
      &(&1["source"] == "core" and &1["outcome"] == "denied" and
          &1["attempt_id"] == delivery["attempt_id"])
    )
  end

  defp conflicting_field?(events, key) do
    events |> Enum.map(& &1[key]) |> Enum.reject(&is_nil/1) |> Enum.uniq() |> length() > 1
  end

  defp request_reason(delivery, core, events),
    do: (delivery || core || List.last(events))["reason_code"]

  defp cache_status(delivery, events), do: (delivery || List.last(events))["cache_status"]
  defp field_or_nil(nil, _), do: nil
  defp field_or_nil(event, key), do: event[key]

  defp namespace(nil), do: "core"
  defp namespace(agent_id) when is_binary(agent_id), do: "agent:" <> agent_id
  defp namespace(_), do: Repo.rollback(:invalid_event)

  # Maintenance and older releases take the exclusive side of this barrier.
  # The two-int namespace lock uses PostgreSQL's disjoint advisory key space.
  # A hash collision can only serialize unrelated namespaces.
  defp lock!(ns) do
    Repo.query!("SELECT pg_advisory_xact_lock_shared(hashtextextended($1::text, 0))", [@lock],
      telemetry_options: [qualification: :access_lock]
    )

    Repo.query!(
      "SELECT pg_advisory_xact_lock(hashtext($1::text), hashtext($2::text))",
      [@lock, ns],
      telemetry_options: [qualification: :namespace_lock]
    )
  end

  defp default(map, key, value), do: if(is_nil(map[key]), do: Map.put(map, key, value), else: map)

  defp string_keys!(attrs) do
    Enum.reduce(attrs, %{}, fn {key, value}, acc ->
      key = if is_atom(key), do: Atom.to_string(key), else: key
      if Map.has_key?(acc, key), do: Repo.rollback(:invalid_event)

      value =
        if is_atom(value) and value not in [nil, true, false],
          do: Atom.to_string(value),
          else: value

      Map.put(acc, key, value)
    end)
  end

  defp safe_transaction(fun) do
    Repo.transaction(fun)
  rescue
    _ in [Postgrex.Error, DBConnection.ConnectionError, Ecto.ConstraintError] ->
      {:error, :storage_unavailable}
  catch
    :exit, _ -> {:error, :storage_unavailable}
  end
end
