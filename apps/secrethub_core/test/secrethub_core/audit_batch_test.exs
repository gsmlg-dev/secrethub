defmodule SecretHub.Core.AuditBatchTest do
  use SecretHub.Core.DataCase, async: false

  alias SecretHub.Core.Audit
  alias SecretHub.Shared.Schemas.AuditLog

  test "single and mixed-version batch appends form one ordered, verifiable history" do
    {:ok, before} = Audit.log_event(event("before"))
    app_id = Ecto.UUID.generate()
    request_id = Ecto.UUID.generate()

    deletion = %{
      event_type: "auth.app_deleted",
      hash_version: 2,
      app_id: app_id,
      correlation_id: request_id,
      event_data: %{"app_id" => app_id}
    }

    assert {:ok, [a, b, c] = batch} = Audit.log_events([event("a"), deletion, event("c")])
    assert {:ok, after_batch} = Audit.log_event(event("after"))
    assert [a.actor_id, b.app_id, c.actor_id] == ["a", app_id, "c"]
    assert Enum.map(batch, & &1.hash_version) == [1, 2, 1]
    assert b.correlation_id == request_id
    assert is_binary(a.correlation_id) and a.correlation_id != c.correlation_id

    for log <- batch do
      assert is_integer(log.id) and log.id > 0
      assert log == Repo.get!(AuditLog, log.id)
      assert log.signature_version == before.signature_version
      assert log.signing_key_id == before.signing_key_id
      assert is_binary(log.signature)
    end

    for {previous, log} <- Enum.zip([before | batch], batch ++ [after_batch]) do
      assert log.previous_hash == previous.current_hash
      assert log.sequence_number == previous.sequence_number + 1
    end

    assert {:ok, :valid} = Audit.verify_chain()
  end

  test "invalid evidence in a later row rolls back the entire batch" do
    {:ok, before} = Audit.log_event(event("before"))
    invalid = %{event_type: "access.observed", hash_version: 2, event_data: %{}}

    assert {:error, changeset} = Audit.log_events([event("valid"), invalid])
    assert changeset.errors[:event_data]
    assert Audit.get_last_audit_entry().id == before.id
    assert {:ok, [next]} = Audit.log_events([event("next")])
    assert next.sequence_number == before.sequence_number + 1
    assert next.previous_hash == before.current_hash
  end

  test "appends remain provisional until the caller commits" do
    before = Repo.aggregate(AuditLog, :count)

    assert {:error, :abort} =
             Repo.transaction(fn ->
               assert {:ok, [_, _]} = Audit.log_events([event("a"), event("b")])
               assert Repo.aggregate(AuditLog, :count) == before + 2
               Repo.rollback(:abort)
             end)

    assert Repo.aggregate(AuditLog, :count) == before
  end

  test "a skipped insert cannot commit a partial batch" do
    Repo.query!("""
    CREATE FUNCTION skip_batch_row() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.actor_id = 'skip' THEN RETURN NULL; END IF;
      RETURN NEW;
    END $$
    """)

    Repo.query!("""
    CREATE TRIGGER skip_batch_row BEFORE INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION skip_batch_row()
    """)

    before = Repo.aggregate(AuditLog, :count)

    assert {:error, :incomplete_append} =
             Audit.log_events([event("a"), event("skip"), event("c")])

    assert Repo.aggregate(AuditLog, :count) == before
  end

  test "malformed and oversized batches cannot write a prefix" do
    valid = event("valid")
    before = Repo.aggregate(AuditLog, :count)

    for rows <- [[], [valid, nil], [valid, %{"actor_id" => "bad"}], List.duplicate(valid, 101)] do
      assert {:error, :invalid_batch} = Audit.log_events(rows)
    end

    assert Repo.aggregate(AuditLog, :count) == before
  end

  test "100 events use one append lock, one head query and one insert" do
    id = make_ref()
    query = Keyword.fetch!(Repo.config(), :telemetry_prefix) ++ [:query]
    :ok = :telemetry.attach(id, query, &__MODULE__.query/4, self())
    on_exit(fn -> :telemetry.detach(id) end)

    events = for i <- 1..100, do: event(Integer.to_string(i))
    assert {:ok, logs} = Audit.log_events(events)
    assert Enum.map(logs, & &1.actor_id) == Enum.map(events, & &1.actor_id)
    assert_received :append_lock
    assert_received :head_read
    assert_received :insert
    refute_received :append_lock
    refute_received :head_read
    refute_received :insert
    assert {:ok, :valid} = Audit.verify_chain()
  end

  def query(_, _, metadata, owner) when owner == self() do
    cond do
      metadata.options[:qualification] == :append_lock -> send(owner, :append_lock)
      metadata.query =~ ~s(FROM "audit_logs") -> send(owner, :head_read)
      metadata.query =~ ~s(INSERT INTO "audit_logs") -> send(owner, :insert)
      true -> :ok
    end
  end

  def query(_, _, _, _), do: :ok

  defp event(actor) do
    %{event_type: "secret.accessed", actor_type: "agent", actor_id: actor, access_granted: true}
  end
end
