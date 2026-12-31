defmodule SecretHub.Agent.AccessAudit.ReporterTest do
  use ExUnit.Case, async: true
  alias SecretHub.Agent.AccessAudit.{Journal, Reporter}
  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    journal = start_supervised!({Journal, state_dir: dir, name: nil})
    admit!(journal)
    %{journal: journal}
  end

  defp admit!(journal) do
    {:ok, _} =
      Journal.admit(
        %{
          operation: "read",
          outcome: "unknown",
          reason_code: "none",
          cache_status: "none",
          identity_status: "unverified",
          attribution: "none"
        },
        journal
      )
  end

  test "a lost acknowledgement after Core commit replays the identical event after reporter restart",
       %{journal: journal} do
    owner = self()

    reporter =
      start_supervised!(
        {Reporter,
         name: nil,
         journal: journal,
         submit: fn events ->
           send(owner, {:committed, events, self()})

           receive do
             :never -> {:ok, %{}}
           end
         end}
      )

    assert_receive {:committed, [event], ^reporter}
    assert {:ok, [^event]} = Journal.batch(journal)
    assert :ok = stop_supervised(Reporter)

    start_supervised!(
      {Reporter,
       name: nil,
       journal: journal,
       interval: 60_000,
       submit: fn events ->
         send(owner, {:replayed, events})
         {:ok, %{"accepted" => [], "duplicates" => Enum.map(events, & &1["event_id"])}}
       end}
    )

    assert_receive {:replayed, [^event]}
    assert eventually(fn -> Journal.batch(journal) == {:ok, []} end)
  end

  test "full chunks drain without the idle delay but partial acknowledgements do not spin",
       %{journal: journal} do
    owner = self()

    for _ <- 1..65, do: admit!(journal)

    {:ok, original} = Journal.batch(journal)

    submit = fn events ->
      send(owner, {:chunk, events})

      ids =
        if hd(events)["producer_sequence"] == 1, do: Enum.map(events, & &1["event_id"]), else: []

      {:ok, %{"accepted" => ids, "duplicates" => []}}
    end

    start_supervised!({Reporter, name: nil, journal: journal, submit: submit, interval: 30_000})
    assert_receive {:chunk, first}, 2_000
    assert_receive {:chunk, second}, 2_000
    assert first == Enum.take(original, 32)
    assert second == Enum.slice(original, 32, 32)
    refute_receive {:chunk, _}, 200
    assert Journal.batch(journal) == {:ok, Enum.drop(original, 32)}
  end

  test "idle polls stay local and a quiet tail is uploaded ahead of the heartbeat", %{
    journal: journal
  } do
    owner = self()

    submit = fn events ->
      send(owner, {:submitted, events})
      {:ok, %{"accepted" => Enum.map(events, & &1["event_id"]), "duplicates" => []}}
    end

    start_supervised!(
      {Reporter,
       name: nil,
       journal: journal,
       submit: submit,
       kubernetes_audit_capable?: fn ->
         send(owner, :peer_check)
         false
       end}
    )

    assert_receive :peer_check, 1_000
    assert_receive {:submitted, [_]}, 1_000
    assert eventually(fn -> Journal.batch(journal) == {:ok, []} end)
    refute_receive :peer_check, 350
    refute Journal.upload_due?(32, 0, journal)

    admit!(journal)
    assert Journal.upload_due?(32, 0, journal)
    refute Journal.upload_due?(32, 5_000, journal)
    admit!(journal)
    refute_receive :peer_check, 400
    assert_receive :peer_check, 2_000
    assert_receive {:submitted, [_, _]}, 1_000
    assert eventually(fn -> Journal.batch(journal) == {:ok, []} end)
  end

  test "busy batches retry with bounded jitter and remain durable until accepted", %{
    journal: journal
  } do
    {:ok, [event]} = Journal.batch(journal)
    owner = self()

    reporter =
      start_supervised!(
        {Reporter,
         name: nil,
         journal: journal,
         submit: fn events ->
           send(owner, {:waiting, events})

           receive do
             {:reply, reply} -> reply
           end
         end}
      )

    assert_receive {:waiting, [^event]}, 1_000
    send(reporter, {:reply, {:error, %{"reason" => "audit_busy"}}})

    assert eventually(fn ->
             match?({:ok, %{"journal_status" => "audit_unavailable"}}, Journal.health(journal))
           end)

    assert {:ok, [^event]} = Journal.batch(journal)
    assert {:ok, []} = Journal.quarantined(journal)
    assert_receive {:waiting, [^event]}, 1_000
    send(reporter, {:reply, {:ok, %{"accepted" => [event["event_id"]], "duplicates" => []}}})
    assert eventually(fn -> Journal.batch(journal) == {:ok, []} end)
  end

  test "busy retries cap separately from transport failures and idle heartbeats", %{
    journal: journal
  } do
    {:ok, [event]} = Journal.batch(journal)

    {:ok, state} =
      Reporter.init(
        journal: journal,
        kubernetes_audit_capable?: fn -> false end,
        submit: fn _ -> {:error, %{"reason" => "audit_busy"}} end
      )

    assert_receive :upload

    busy =
      Enum.reduce(0..10, state, fn retries, prev ->
        {:noreply, next, delay} = Reporter.handle_info(:upload, prev)
        base = 100 * Integer.pow(2, min(retries, 2))
        assert delay > base and delay <= base * 2
        next
      end)

    {:noreply, _, delay} =
      Reporter.handle_info(:upload, %{busy | submit: fn _ -> {:error, :timeout} end})

    assert delay in 1_500..2_000
    assert {:ok, [^event]} = Journal.batch(journal)
    assert :ok = Journal.acknowledge([event["event_id"]], journal)
    {:noreply, idle, _} = Reporter.handle_info(:upload, state)
    assert is_integer(idle.deadline)
    assert idle.retries == 0
  end

  test "busy journals cannot defer a full batch or move the heartbeat deadline", %{
    journal: journal
  } do
    owner = self()

    {:ok, state} =
      Reporter.init(
        journal: journal,
        kubernetes_audit_capable?: fn -> false end,
        submit: fn events ->
          send(owner, {:seen, length(events)})
          {:ok, %{"accepted" => Enum.map(events, & &1["event_id"]), "duplicates" => []}}
        end
      )

    assert_receive :upload
    {:noreply, watch, _} = Reporter.handle_info(:upload, state)
    assert_receive {:seen, 1}
    for _ <- 1..32, do: admit!(journal)
    assert Journal.upload_due?(32, 60_000, journal)
    {:noreply, watch, _} = Reporter.handle_info(:timeout, watch)
    assert_receive {:seen, 32}
    admit!(journal)
    assert {:noreply, ^watch, _} = Reporter.handle_info(:timeout, watch)
    refute_received {:seen, _}
    Reporter.handle_info(:timeout, %{watch | deadline: System.monotonic_time(:millisecond)})
    assert_receive {:seen, 1}
    assert {:ok, []} = Journal.batch(journal)
  end

  test "success replies acknowledge only explicitly returned submitted IDs", %{journal: journal} do
    owner = self()

    start_supervised!(
      {Reporter,
       name: nil,
       journal: journal,
       submit: fn events ->
         send(owner, {:submitted, events})
         {:ok, %{"accepted" => [], "duplicates" => []}}
       end}
    )

    assert_receive {:submitted, [event]}
    assert {:ok, [^event]} = Journal.batch(journal)
  end

  test "forged acknowledgements and transient failures preserve pending evidence", %{
    journal: journal
  } do
    owner = self()

    for reply <- [
          {:ok, %{"accepted" => [Ecto.UUID.generate()], "duplicates" => []}},
          {:error, :timeout},
          {:error, :unsupported}
        ] do
      start_supervised!(
        {Reporter,
         name: nil,
         journal: journal,
         submit: fn events ->
           send(owner, {:submitted, events})
           reply
         end}
      )

      assert_receive {:submitted, [event]}
      assert eventually(fn -> Journal.batch(journal) == {:ok, [event]} end)
      assert :ok = stop_supervised(Reporter)
    end
  end

  test "permanent schema rejection preserves original envelope in visible quarantine", %{
    journal: journal
  } do
    start_supervised!(
      {Reporter,
       name: nil,
       journal: journal,
       submit: fn _ ->
         {:error, %{"reason" => "unsupported_schema"}}
       end}
    )

    assert eventually(fn ->
             case Journal.health(journal) do
               {:ok, %{"quarantined_events" => 1}} -> true
               _ -> false
             end
           end)

    assert {:ok, []} = Journal.batch(journal)
  end

  test "old peers never receive v3 evidence and compatible peers can drain it", %{
    journal: journal
  } do
    attrs = %{
      operation: "read",
      outcome: "unknown",
      reason_code: "none",
      cache_status: "none",
      identity_status: "unverified",
      attribution: "none",
      schema_version: 3,
      principal_type: "kubernetes_workload"
    }

    assert {:ok, _} = Journal.admit(attrs, journal)
    assert {:ok, [legacy, workload]} = Journal.batch(journal)
    owner = self()

    submit = fn events ->
      send(owner, {:submitted, events})
      {:ok, %{"accepted" => Enum.map(events, & &1["event_id"]), "duplicates" => []}}
    end

    start_supervised!(
      {Reporter,
       name: nil, journal: journal, kubernetes_audit_capable?: fn -> false end, submit: submit}
    )

    assert_receive {:submitted, [^legacy]}
    assert eventually(fn -> Journal.batch(journal) == {:ok, [workload]} end)

    assert eventually(fn ->
             match?({:ok, %{"journal_status" => "unsupported"}}, Journal.health(journal))
           end)

    assert :ok = stop_supervised(Reporter)

    start_supervised!(
      {Reporter,
       name: nil, journal: journal, kubernetes_audit_capable?: fn -> true end, submit: submit}
    )

    assert_receive {:submitted, [^workload]}
    assert eventually(fn -> Journal.batch(journal) == {:ok, []} end)
  end

  test "events beyond retained Core history are preserved for explicit recovery", %{
    journal: journal
  } do
    start_supervised!(
      {Reporter,
       name: nil,
       journal: journal,
       submit: fn _ ->
         {:error, %{"reason" => "outside_retention"}}
       end}
    )

    assert eventually(fn ->
             case Journal.health(journal) do
               {:ok, %{"quarantined_events" => 1}} -> true
               _ -> false
             end
           end)

    assert {:ok, []} = Journal.batch(journal)
  end

  test "one bounded upload is in flight and reporter loss never loses the journal", %{
    journal: journal
  } do
    owner = self()

    pid =
      start_supervised!(
        {Reporter,
         name: nil,
         journal: journal,
         submit: fn events ->
           send(owner, {:in_flight, events})

           receive do
             :never -> {:error, :timeout}
           end
         end}
      )

    assert_receive {:in_flight, [_]}
    refute_receive {:in_flight, _}
    assert :ok = stop_supervised(Reporter)
    refute Process.alive?(pid)
    assert {:ok, [_]} = Journal.batch(journal)
  end

  defp eventually(fun, attempts \\ 100)
  defp eventually(_fun, 0), do: false

  defp eventually(fun, attempts) do
    if fun.(),
      do: true,
      else:
        (
          Process.sleep(10)
          eventually(fun, attempts - 1)
        )
  end
end
