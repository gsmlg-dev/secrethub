defmodule SecretHub.Core.AccessAuditBatchTest do
  use SecretHub.Core.DataCase, async: true

  alias SecretHub.Core.AccessAudit.Batch
  alias SecretHub.Shared.AccessAudit.Event

  test "one replay query checks a full batch and keeps input order" do
    producer = Ecto.UUID.generate()
    events = for seq <- 100..1//-1, do: event(producer, seq)
    id = make_ref()
    query = Keyword.fetch!(Repo.config(), :telemetry_prefix) ++ [:query]
    :ok = :telemetry.attach(id, query, &__MODULE__.query/4, self())
    on_exit(fn -> :telemetry.detach(id) end)

    assert {[], []} = Batch.classify!("agent:batch", [])
    refute_received :probe
    assert {accepted, []} = Batch.classify!("agent:batch", events)
    assert accepted == Enum.map(events, &{&1, Event.canonical(&1)})
    assert_received :probe
    refute_received :probe
  end

  test "repeated event and sequence keys are scoped to their producers" do
    a = event(Ecto.UUID.generate(), 42)
    b = event(a["producer_id"], 41)
    c = Map.put(a, "producer_id", Ecto.UUID.generate())

    assert {[{^a, _}, {^b, _}, {^c, _}], ids} =
             Batch.classify!("agent:batch", [a, b, b, c, a, c])

    assert ids == [b["event_id"], a["event_id"], c["event_id"]]
  end

  test "a repeated id with a different payload takes precedence over sequence reuse" do
    a = event(Ecto.UUID.generate(), 1)
    changed = Map.put(a, "reason_code", "internal_error")
    reused = event(a["producer_id"], 1)

    assert {:error, :event_conflict} = classify([a, changed, reused])
    assert {:error, :sequence_conflict} = classify([a, reused, changed])
  end

  test "missing checkpoint cannot acknowledge replay even if a tombstone digest matches" do
    a = event(Ecto.UUID.generate(), 1)

    tombstone(a)
    assert {:error, :audit_unavailable} = classify([a])
    assert {[{^a, _}], []} = Batch.classify!("agent:other", [a])
  end

  test "a read checks both sequence slots before the grant is signed" do
    grant = event(Ecto.UUID.generate(), 1)
    terminal_id = Ecto.UUID.generate()
    assert {:ok, 0} = reserve(grant, terminal_id)
    assert {:error, :audit_unavailable} = reserve(grant, grant["event_id"])
    tombstone(event(grant["producer_id"], 2))
    assert {:error, :audit_unavailable} = reserve(grant, terminal_id)
  end

  test "the grant and terminal must both fit in the request budget" do
    grant = event(Ecto.UUID.generate(), 1)
    request = Ecto.UUID.dump!(grant["request_id"])
    other = Ecto.UUID.dump!(Ecto.UUID.generate())

    fill = fn first, last ->
      Repo.query!(
        """
        INSERT INTO access_audit_events
          (namespace, event_id, producer_id, producer_sequence, request_id, envelope,
           canonical, observed_at, received_at, audit_log_id, audit_log_timestamp)
        SELECT 'agent:batch', gen_random_uuid(), $1, n, $2, '{}', '{}', now(), now(), n, now()
        FROM generate_series($3::int, $4::int) n
        """,
        [other, request, first, last]
      )
    end

    fill.(1, 998)
    assert {:ok, 998} = reserve(grant, Ecto.UUID.generate())
    fill.(999, 999)
    assert {:error, :audit_unavailable} = reserve(grant, Ecto.UUID.generate())
  end

  defp reserve(grant, id),
    do: Repo.transaction(fn -> Batch.reserve_read!("agent:batch", grant, id) end)

  defp tombstone(a) do
    Repo.insert_all("access_audit_event_tombstones", [
      %{
        namespace: "agent:batch",
        producer_id: Ecto.UUID.dump!(a["producer_id"]),
        event_id: Ecto.UUID.dump!(a["event_id"]),
        producer_sequence: a["producer_sequence"],
        request_id: Ecto.UUID.dump!(a["request_id"]),
        canonical_digest:
          :crypto.hash(:sha256, Event.canonical(a)) |> Base.encode16(case: :lower),
        audit_sequence_number: 999_999
      }
    ])
  end

  def query(_, _, _, owner) when owner == self(), do: send(owner, :probe)
  def query(_, _, _, _), do: :ok

  defp classify(events), do: Repo.transaction(fn -> Batch.classify!("agent:batch", events) end)

  defp event(producer_id, seq) do
    {:ok, event} =
      Event.validate(%{
        schema_version: 1,
        event_id: Ecto.UUID.generate(),
        producer_id: producer_id,
        producer_sequence: seq,
        request_id: Ecto.UUID.generate(),
        source: "agent",
        phase: "admitted",
        observed_at: DateTime.to_iso8601(DateTime.utc_now()),
        identity_status: "unverified",
        attribution: "none",
        operation: "read",
        outcome: "unknown",
        reason_code: "none",
        cache_status: "none"
      })

    event
  end
end
