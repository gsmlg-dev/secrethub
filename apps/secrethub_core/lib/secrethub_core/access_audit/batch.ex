defmodule SecretHub.Core.AccessAudit.Batch do
  @moduledoc """
  Replay and request-limit checks for validated observations under the access
  audit lock. The caller keeps that lock through persistence and projection.
  """
  alias SecretHub.Core.AccessAudit.Retention
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.AccessAudit.Event

  @max_request_observations 1_000

  def max_request_observations, do: @max_request_observations

  # Probe the two unique producer keys separately. The UUID arrays describe
  # exact tuples, never a cross product of unrelated producers and sequences.
  # Each result corresponds to one input position, even for repeated events.
  # Keep the checkpoint join outer so a missing checkpoint fails verification.
  @probe """
  SELECT t.audit_sequence_number, t.producer_sequence, t.request_id::text,
         t.canonical_digest, c.checkpoint,
         EXISTS (SELECT 1 FROM access_audit_event_tombstones s
                 WHERE s.namespace = $1 AND s.producer_id = i.producer_id
                   AND s.producer_sequence = i.producer_sequence),
         EXISTS (SELECT 1 FROM access_audit_expired_requests r
                 WHERE r.namespace = $1 AND r.request_id = i.request_id),
         e.canonical,
         EXISTS (SELECT 1 FROM access_audit_events s
                 WHERE s.namespace = $1 AND s.producer_id = i.producer_id
                   AND s.producer_sequence = i.producer_sequence),
         (SELECT count(*) FROM
            (SELECT 1 FROM access_audit_events o
             WHERE o.namespace = $1 AND o.request_id = i.request_id LIMIT $6) AS bounded)
  FROM unnest($2::uuid[], $3::uuid[], $4::bigint[], $5::uuid[])
       WITH ORDINALITY AS i(producer_id, event_id, producer_sequence, request_id, pos)
  LEFT JOIN access_audit_event_tombstones t
    ON t.namespace = $1 AND t.producer_id = i.producer_id AND t.event_id = i.event_id
  LEFT JOIN access_audit_chain_checkpoints c ON c.sequence_number = t.audit_sequence_number
  LEFT JOIN access_audit_events e
    ON e.namespace = $1 AND e.producer_id = i.producer_id AND e.event_id = i.event_id
  ORDER BY i.pos
  """

  @doc false
  def classify!(_namespace, []), do: {[], []}

  def classify!(namespace, events) do
    rows = probe!(namespace, events)
    classify_rows!(namespace, events, rows)
  end

  # A server-generated grant and access must both be new. The caller owns
  # the namespace until commit. Only the two producer keys and the request
  # are reserved here. The terminal evidence is still observed after the read.
  def reserve_read!(ns, %{"event_id" => grant_id} = grant, access_id) do
    next = %{
      grant
      | "event_id" => access_id,
        "producer_sequence" => grant["producer_sequence"] + 1
    }

    case probe!(ns, [grant, next]) do
      [
        [nil, _, _, _, _, false, false, nil, false, n],
        [nil, _, _, _, _, false, false, nil, false, n]
      ]
      when n + 2 <= @max_request_observations and access_id != grant_id ->
        n

      _ ->
        Repo.rollback(:audit_unavailable)
    end
  end

  defp probe!(namespace, events) do
    params = [
      namespace,
      Enum.map(events, &Ecto.UUID.dump!(&1["producer_id"])),
      Enum.map(events, &Ecto.UUID.dump!(&1["event_id"])),
      Enum.map(events, & &1["producer_sequence"]),
      Enum.map(events, &Ecto.UUID.dump!(&1["request_id"])),
      @max_request_observations
    ]

    rows = Repo.query!(@probe, params, cache_statement: "access_audit_replay_v1").rows
    if length(rows) != length(events), do: Repo.rollback(:audit_unavailable)

    rows
  end

  defp classify_rows!(namespace, events, rows) do
    # Mirror sequential insertion for conflicts and duplicates within the
    # same batch. Only newly admitted rows consume a request slot.
    initial = %{
      namespace: namespace,
      ids: %{},
      sequences: MapSet.new(),
      counts: %{},
      new: [],
      duplicates: []
    }

    result = Enum.zip_reduce(events, rows, initial, &classify_row!/3)
    {Enum.reverse(result.new), Enum.reverse(result.duplicates)}
  end

  defp classify_row!(event, [position, seq, request, digest, checkpoint | _], acc)
       when not is_nil(position) do
    tombstone = %{
      namespace: acc.namespace,
      producer_id: event["producer_id"],
      event_id: event["event_id"],
      producer_sequence: seq,
      request_id: request,
      canonical_digest: digest,
      audit_sequence_number: position
    }

    Retention.verify_replay!(tombstone, checkpoint, Event.canonical(event))
    duplicate(event, acc)
  end

  defp classify_row!(event, [nil, _, _, _, _, retired, expired, live, taken, count], acc) do
    producer = event["producer_id"]
    id = {producer, event["event_id"]}
    seq = {producer, event["producer_sequence"]}
    request = event["request_id"]
    total = Map.get(acc.counts, request, count)
    existing = Map.get(acc.ids, id, live)
    canonical = Event.canonical(event)

    cond do
      retired ->
        Repo.rollback(:sequence_conflict)

      expired ->
        Repo.rollback(:outside_retention)

      existing == canonical ->
        duplicate(event, acc)

      not is_nil(existing) ->
        Repo.rollback(:event_conflict)

      taken or MapSet.member?(acc.sequences, seq) ->
        Repo.rollback(:sequence_conflict)

      total >= @max_request_observations ->
        Repo.rollback(:request_limit_exceeded)

      true ->
        %{
          acc
          | ids: Map.put(acc.ids, id, canonical),
            sequences: MapSet.put(acc.sequences, seq),
            counts: Map.put(acc.counts, request, total + 1),
            new: [{event, canonical} | acc.new]
        }
    end
  end

  defp duplicate(event, acc), do: %{acc | duplicates: [event["event_id"] | acc.duplicates]}
end
