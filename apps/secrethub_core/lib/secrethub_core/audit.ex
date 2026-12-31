defmodule SecretHub.Core.Audit do
  @moduledoc """
  Audit logging module with tamper-evident hash chains.

  Provides secure, tamper-evident audit logging for all security-relevant events.
  Uses cryptographic hash chains to detect any unauthorized modifications to logs.

  ## Hash Chain Algorithm

  Each audit log entry contains:
  - `current_hash`: SHA-256 hash of the entry's fields
  - `previous_hash`: Reference to the previous entry's `current_hash`
  - `signature`: HMAC signature for additional integrity verification

  The hash chain ensures:
  1. Sequential integrity - entries cannot be inserted between existing ones
  2. Tamper detection - any modification breaks the chain
  3. Deletion detection - removing entries breaks the chain

  ## Event Types

  Supported event types:
  - Secret access: `secret.accessed`, `secret.dynamic_issued`, `secret.lease_renewed`
  - Secret mutations: `secret.created`, `secret.updated`, `secret.rotated`, `secret.deleted`
  - Authentication: `auth.*`
  - Policy changes: `policy.*`
  - System events: `system.*`

  ## Usage

      # Log a secret access event
      Audit.log_event(%{
        event_type: "secret.accessed",
        actor_type: "agent",
        actor_id: "agent-prod-01",
        secret_id: secret.id,
        access_granted: true,
        policy_matched: "read-policy",
        source_ip: "10.0.1.5"
      })

      # Verify audit log integrity
      case Audit.verify_chain() do
        {:ok, :valid} -> IO.puts("Audit log integrity verified")
        {:error, reason} -> IO.puts("Integrity check failed: \#{reason}")
      end

      # Search audit logs
      logs = Audit.search_logs(%{
        event_type: "secret.accessed",
        actor_id: "agent-prod-01",
        from: ~U[2023-10-01 00:00:00Z],
        to: ~U[2023-10-31 23:59:59Z]
      })
  """

  require Logger
  import Ecto.Query

  alias SecretHub.Core.AccessAudit.Retention
  alias SecretHub.Core.Audit.SigningKeys
  alias SecretHub.Core.{CanonicalJSON, Repo}
  alias SecretHub.Shared.Schemas.AuditLog

  @append_lock_name "secrethub:audit-log-append:v1"

  @doc """
  Log an audit event with hash chain integrity.

  ## Parameters

  - `event_attrs` - Map containing event details:
    - `event_type` (required) - Type of event (see `AuditLog.valid_event_types/0`)
    - `actor_type` - Type of actor (agent, app, admin)
    - `actor_id` - ID of the actor
    - `secret_id` - ID of accessed secret (if applicable)
    - `access_granted` - Boolean indicating access result
    - `policy_matched` - Name of policy that allowed/denied access
    - `source_ip` - Source IP address
    - `event_data` - Additional event-specific data

  ## Returns

  - `{:ok, audit_log}` - Successfully logged event
  - `{:error, changeset}` - Validation failed

  ## Examples

      iex> Audit.log_event(%{
        event_type: "secret.accessed",
        actor_type: "agent",
        actor_id: "agent-001",
        secret_id: "secret-uuid",
        access_granted: true
      })
      {:ok, %AuditLog{}}
  """
  @spec log_event(map()) :: {:ok, AuditLog.t()} | {:error, Ecto.Changeset.t()}
  def log_event(event_attrs) do
    with {:ok, signing_key} <- SigningKeys.active(Application.get_all_env(:secrethub_core)) do
      Repo.transaction(fn ->
        acquire_append_lock!()
        do_log_event(event_attrs, 0, signing_key)
      end)
      |> case do
        {:ok, result} -> result
        {:error, reason} -> {:error, reason}
      end
    end
  end

  @doc """
  Append a bounded list of events atomically and return the persisted entries in
  input order. Each event passes the ordinary changeset checks and links to the
  signature chain in sequence. The append lock lasts until the outer transaction
  commits, including when a caller also persists related observations.
  """
  @spec log_events([map()]) :: {:ok, [AuditLog.t()]} | {:error, term()}
  def log_events(events) when is_list(events) and length(events) in 1..100 do
    with {:ok, signing_key} <- SigningKeys.active(Application.get_all_env(:secrethub_core)) do
      Repo.transaction(fn ->
        acquire_append_lock!()
        {rows, _} = Enum.map_reduce(events, append_head(), &batch_row!(&1, &2, signing_key))
        insert_batch!(rows)
      end)
    end
  end

  def log_events(_), do: {:error, :invalid_batch}

  # Partition routing need not preserve RETURNING order. Fail closed even
  # if a database trigger silently suppresses one of the inserts.
  defp insert_batch!(rows) do
    count = length(rows)

    case Repo.insert_all(AuditLog, rows, returning: true) do
      {^count, logs} -> Enum.sort_by(logs, & &1.sequence_number)
      _ -> Repo.rollback(:incomplete_append)
    end
  end

  defp batch_row!(attrs, head, signing_key) when is_map(attrs) do
    unless Enum.all?(Map.keys(attrs), &is_atom/1), do: Repo.rollback(:invalid_batch)

    case signed_changeset(attrs, head, signing_key) do
      {:ok, changeset} ->
        # insert_all/3 skips schema defaults. Keep both versions explicit,
        # even if casting omitted an unchanged default from the changeset.
        row =
          changeset.changes
          |> Map.put(:hash_version, Ecto.Changeset.get_field(changeset, :hash_version))
          |> Map.put(:signature_version, signing_key.version)

        {row, row}

      {:error, reason} ->
        Repo.rollback(reason)
    end
  end

  defp batch_row!(_, _, _), do: Repo.rollback(:invalid_batch)

  defp append_head do
    Repo.one(
      from(a in AuditLog,
        order_by: [desc: a.sequence_number],
        limit: 1,
        select: %{sequence_number: a.sequence_number, current_hash: a.current_hash}
      )
    ) || %{sequence_number: 0, current_hash: "GENESIS"}
  end

  defp signed_changeset(event_attrs, head, signing_key) do
    timestamp = DateTime.utc_now() |> DateTime.truncate(:second)

    attrs =
      event_attrs
      |> Map.put(:event_id, Ecto.UUID.generate())
      |> Map.put(:sequence_number, head.sequence_number + 1)
      |> Map.put(:timestamp, timestamp)
      |> Map.put(:previous_hash, head.current_hash)
      |> Map.put(:signature_version, signing_key.version)
      |> Map.put(:signing_key_id, signing_key.id)
      |> Map.put_new_lazy(:correlation_id, &Ecto.UUID.generate/0)
      |> Map.put(:created_at, timestamp)

    with {:ok, changeset} <- validate_and_normalize_attrs(attrs) do
      audit_log = Ecto.Changeset.apply_changes(changeset)
      current_hash = calculate_entry_hash(audit_log)
      signature = sign_entry(%{audit_log | current_hash: current_hash}, signing_key.secret)

      signed =
        changeset
        |> Ecto.Changeset.put_change(:current_hash, current_hash)
        |> Ecto.Changeset.put_change(:signature, signature)

      {:ok, signed}
    end
  end

  @max_retries 10
  defp do_log_event(event_attrs, retry_count, signing_key) do
    with {:ok, signed} <- signed_changeset(event_attrs, append_head(), signing_key) do
      Repo.insert(signed)
    end
    |> case do
      {:ok, log} = result ->
        Logger.debug("Audit event logged",
          event_type: log.event_type,
          sequence: log.sequence_number
        )

        result

      {:error, changeset} = error ->
        Logger.error("Failed to log audit event",
          errors: inspect(changeset.errors),
          event_type: event_attrs[:event_type]
        )

        error
    end
  rescue
    Ecto.ConstraintError ->
      if retry_count < @max_retries do
        # Sequence number collision from concurrent inserts; retry with fresh sequence
        do_log_event(event_attrs, retry_count + 1, signing_key)
      else
        Logger.error("Failed to log audit event after #{@max_retries} retries",
          event_type: event_attrs[:event_type]
        )

        {:error, :constraint_conflict}
      end
  end

  @doc """
  Get the last audit log entry (highest sequence number).
  """
  @spec get_last_audit_entry() :: AuditLog.t() | nil
  def get_last_audit_entry do
    query =
      from(a in AuditLog,
        order_by: [desc: a.sequence_number],
        limit: 1
      )

    Repo.one(query)
  end

  @doc """
  Verify the integrity of the entire audit log chain.

  Checks:
  1. Sequential ordering (no gaps in sequence numbers)
  2. Hash chain integrity (each entry references previous)
  3. Signature validity (HMAC verification)

  ## Returns

  - `{:ok, :valid}` - Chain is valid
  - `{:error, reason}` - Chain is invalid with details
  """
  @spec verify_chain() :: {:ok, :valid} | {:error, String.t()}
  def verify_chain do
    {:ok, result} = Repo.transaction(&verify_snapshot/0, timeout: :timer.minutes(15))
    result
  end

  defp verify_snapshot do
    logs =
      from(a in AuditLog, order_by: [asc: a.sequence_number])
      |> Repo.stream(max_rows: 256)

    with {:ok, entries} <- Retention.chain_entries(logs) do
      case Enum.reduce_while(entries, {0, "GENESIS"}, &verify_link/2) do
        {:error, _} = error -> error
        _ -> {:ok, :valid}
      end
    end
  end

  defp verify_link(log, {previous_sequence, previous_hash}) do
    with :ok <- verify_position(log, previous_sequence, previous_hash),
         :ok <- verify_entry(log) do
      {:cont, {log.sequence_number, log.current_hash}}
    else
      error -> {:halt, error}
    end
  end

  defp verify_position(log, sequence, hash) do
    cond do
      sequence == 0 and log.sequence_number != 1 ->
        {:error, "Chain does not start at sequence 1"}

      log.sequence_number != sequence + 1 ->
        {:error, "Sequence gap detected: expected #{sequence + 1}, got #{log.sequence_number}"}

      log.previous_hash != hash ->
        {:error, "Hash chain broken at sequence #{log.sequence_number}: previous_hash mismatch"}

      true ->
        :ok
    end
  end

  @doc false
  def verify_retention_entry(%AuditLog{event_type: "access.observed", hash_version: 2} = log),
    do: verify_entry(log)

  def verify_retention_entry(_), do: {:error, :invalid_retention_source}

  @doc false
  def verify_retention_signature(%AuditLog{} = log),
    do: if(verify_signature(log), do: :ok, else: {:error, :invalid_retention_signature})

  @doc """
  Search audit logs with filters.

  ## Filters

  - `:event_type` - Filter by event type
  - `:actor_type` - Filter by actor type (agent, app, admin)
  - `:actor_id` - Filter by specific actor ID
  - `:agent_id` - Filter by public Agent ID, including management events
  - `:secret_id` - Filter by secret ID
  - `:access_granted` - Filter by access result (true/false)
  - `:from` - Start timestamp (DateTime)
  - `:to` - End timestamp (DateTime)
  - `:limit` - Maximum number of results (default: 100)
  - `:offset` - Pagination offset

  ## Examples

      iex> Audit.search_logs(%{
        event_type: "secret.accessed",
        from: ~U[2023-10-01 00:00:00Z],
        limit: 50
      })
      [%AuditLog{}, ...]
  """
  @spec search_logs(map()) :: [AuditLog.t()]
  def search_logs(filters \\ %{}) do
    # Several signed events can share a timestamp. Use append order for ties.
    query = from(a in AuditLog, order_by: [desc: a.timestamp, desc: a.sequence_number])

    query =
      Enum.reduce(filters, query, fn
        {:event_type, type}, q ->
          where(q, [a], a.event_type == ^type)

        {:actor_type, type}, q ->
          where(q, [a], a.actor_type == ^type)

        {:actor_id, id}, q ->
          where(q, [a], a.actor_id == ^id)

        {:agent_id, id}, q ->
          where(q, [a], a.agent_id == ^id)

        {:secret_id, id}, q ->
          where(q, [a], a.secret_id == ^id)

        {:access_granted, granted}, q ->
          where(q, [a], a.access_granted == ^granted)

        {:from, datetime}, q ->
          where(q, [a], a.timestamp >= ^datetime)

        {:to, datetime}, q ->
          where(q, [a], a.timestamp <= ^datetime)

        {:correlation_id, id}, q ->
          where(q, [a], a.correlation_id == ^id)

        {:limit, limit}, q ->
          limit(q, ^limit)

        {:offset, offset}, q ->
          offset(q, ^offset)

        _, q ->
          q
      end)

    Repo.all(query)
  end

  @doc """
  Get audit log by ID.
  """
  @spec get_log(binary()) :: {:ok, AuditLog.t()} | {:error, :not_found}
  def get_log(log_id) do
    case Repo.get(AuditLog, log_id) do
      nil -> {:error, :not_found}
      log -> {:ok, log}
    end
  end

  @doc """
  Get statistics about audit logs.
  """
  @spec get_stats() :: map()
  def get_stats do
    total = Repo.aggregate(AuditLog, :count, :id)

    access_granted =
      Repo.aggregate(
        from(a in AuditLog, where: a.access_granted == true),
        :count,
        :id
      )

    access_denied =
      Repo.aggregate(
        from(a in AuditLog, where: a.access_granted == false),
        :count,
        :id
      )

    # Get event type distribution
    event_types =
      Repo.all(
        from(a in AuditLog,
          group_by: a.event_type,
          select: {a.event_type, count(a.id)}
        )
      )
      |> Enum.into(%{})

    # Get recent activity (last 24 hours)
    yesterday = DateTime.add(DateTime.utc_now() |> DateTime.truncate(:second), -86_400, :second)

    recent_count =
      Repo.aggregate(
        from(a in AuditLog, where: a.timestamp >= ^yesterday),
        :count,
        :id
      )

    %{
      total: total,
      access_granted: access_granted,
      access_denied: access_denied,
      event_types: event_types,
      recent_24h: recent_count
    }
  end

  @doc """
  Export audit logs to CSV format.

  ## Parameters

  - `filters` - Same filters as `search_logs/1`

  ## Returns

  CSV string with audit log data.
  """
  @spec export_to_csv(map()) :: String.t()
  def export_to_csv(filters \\ %{}) do
    logs = search_logs(filters)

    headers = [
      "Timestamp",
      "Event Type",
      "Actor Type",
      "Actor ID",
      "Secret ID",
      "Access Granted",
      "Policy Matched",
      "Denial Reason",
      "Source IP",
      "Correlation ID"
    ]

    rows =
      Enum.map(logs, fn log ->
        [
          DateTime.to_iso8601(log.timestamp),
          log.event_type,
          log.actor_type || "",
          log.actor_id || "",
          log.secret_id || "",
          to_string(log.access_granted || false),
          log.policy_matched || "",
          log.denial_reason || "",
          to_string(log.source_ip || ""),
          log.correlation_id || ""
        ]
      end)

    ([headers] ++ rows)
    |> Enum.map_join("\n", &Enum.join(&1, ","))
  end

  @doc """
  List audit logs for verification (hash chain verification worker).

  Returns logs older than the cutoff date that need verification.

  ## Options

  - `:limit` - Maximum number of logs to return (default: 1000)
  """
  @spec list_logs_for_verification(DateTime.t(), keyword()) :: [AuditLog.t()]
  def list_logs_for_verification(cutoff_date, opts \\ []) do
    limit = Keyword.get(opts, :limit, 1000)

    query =
      from(a in AuditLog,
        where: a.timestamp < ^cutoff_date,
        order_by: [asc: a.sequence_number],
        limit: ^limit
      )

    Repo.all(query)
  end

  @doc """
  List audit logs for archival (audit archival worker).

  Returns logs older than the cutoff date that need to be archived.

  ## Options

  - `:limit` - Maximum number of logs to return (default: 10000)
  """
  @spec list_logs_for_archival(DateTime.t(), keyword()) :: [AuditLog.t()]
  def list_logs_for_archival(cutoff_date, opts \\ []) do
    limit = Keyword.get(opts, :limit, 10_000)

    query =
      from(a in AuditLog,
        where: a.timestamp < ^cutoff_date,
        order_by: [asc: a.sequence_number],
        limit: ^limit
      )

    Repo.all(query)
  end

  @doc """
  Mark audit logs as archived.

  Updates the archived status of logs with the given IDs.
  """
  @spec mark_as_archived([binary()]) :: {integer(), nil | [term()]}
  def mark_as_archived(log_ids) when is_list(log_ids) do
    query = from(a in AuditLog, where: a.id in ^log_ids)

    Repo.update_all(query,
      set: [archived: true, archived_at: DateTime.utc_now() |> DateTime.truncate(:second)]
    )
  end

  ## Private Functions

  defp acquire_append_lock! do
    Repo.query!(
      "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
      [@append_lock_name],
      telemetry_options: [qualification: :append_lock]
    )

    :ok
  end

  defp validate_and_normalize_attrs(attrs) do
    changeset = AuditLog.changeset(%AuditLog{}, attrs)

    if changeset.valid? do
      {:ok, changeset}
    else
      {:error, changeset}
    end
  end

  defp calculate_entry_hash(attrs) do
    case Map.get(attrs, :hash_version, 1) do
      1 -> calculate_v1_entry_hash(attrs)
      2 -> calculate_v2_entry_hash(attrs)
    end
  end

  defp calculate_v1_entry_hash(attrs) do
    content =
      [
        Map.get(attrs, :sequence_number),
        attrs |> Map.get(:timestamp) |> DateTime.to_iso8601(),
        Map.get(attrs, :event_type),
        Map.get(attrs, :actor_type) || "",
        Map.get(attrs, :actor_id) || "",
        Map.get(attrs, :secret_id) || "",
        Map.get(attrs, :access_granted) || false,
        Map.get(attrs, :previous_hash)
      ]
      |> Enum.join("|")

    sha256(content)
  end

  defp calculate_v2_entry_hash(attrs) do
    %{
      "hash_version" => Map.get(attrs, :hash_version),
      "sequence_number" => Map.get(attrs, :sequence_number),
      "timestamp" => Map.get(attrs, :timestamp),
      "event_type" => Map.get(attrs, :event_type),
      "actor_type" => Map.get(attrs, :actor_type) || "",
      "actor_id" => Map.get(attrs, :actor_id) || "",
      "secret_id" => Map.get(attrs, :secret_id) || "",
      "access_granted" => Map.get(attrs, :access_granted) || false,
      "previous_hash" => Map.get(attrs, :previous_hash),
      "event_data" => Map.get(attrs, :event_data)
    }
    |> CanonicalJSON.encode!()
    |> sha256()
  end

  defp sign_entry(attrs, key) do
    attrs
    |> signature_payload()
    |> hmac(key)
  end

  defp verify_signature(log) do
    with {:ok, key} <-
           SigningKeys.verification_key(
             Application.get_all_env(:secrethub_core),
             log.signing_key_id,
             log.signature_version
           ),
         true <- is_binary(log.signature),
         expected = sign_entry(log, key),
         true <- byte_size(log.signature) == byte_size(expected) do
      :crypto.hash_equals(log.signature, expected)
    else
      _ -> false
    end
  end

  defp signature_payload(attrs) do
    content = signature_content(attrs, attrs.hash_version)

    if attrs.signature_version == 2 do
      CanonicalJSON.encode!(%{
        "signature_version" => 2,
        "signing_key_id" => attrs.signing_key_id,
        "hash_version" => attrs.hash_version,
        "content" => content
      })
    else
      content
    end
  end

  defp signature_content(attrs, 1) do
    [
      Map.get(attrs, :event_id),
      Map.get(attrs, :sequence_number),
      Map.get(attrs, :current_hash)
    ]
    |> Enum.join("|")
  end

  defp signature_content(attrs, 2) do
    [
      Map.get(attrs, :event_id),
      Map.get(attrs, :sequence_number),
      Map.get(attrs, :hash_version),
      Map.get(attrs, :current_hash)
    ]
    |> Enum.join("|")
  end

  defp sha256(content) do
    :crypto.hash(:sha256, content)
    |> Base.encode16(case: :lower)
  end

  defp hmac(content, key) do
    :crypto.mac(:hmac, :sha256, key, content)
    |> Base.encode16(case: :lower)
  end

  defp verify_entry(%{retention_checkpoint: checkpoint}),
    do: Retention.verify_checkpoint(checkpoint)

  defp verify_entry(%AuditLog{hash_version: hash_version} = log)
       when hash_version in [1, 2] do
    cond do
      log.current_hash != calculate_entry_hash(log) ->
        {:error, "Current hash mismatch at sequence #{log.sequence_number}"}

      !verify_signature(log) ->
        {:error, "Invalid signature at sequence #{log.sequence_number}"}

      true ->
        :ok
    end
  end

  defp verify_entry(log) do
    {:error,
     "Unsupported hash version #{inspect(log.hash_version)} at sequence #{log.sequence_number}"}
  end
end
