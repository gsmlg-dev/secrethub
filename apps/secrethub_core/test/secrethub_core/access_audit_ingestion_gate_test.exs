defmodule SecretHub.Core.AccessAudit.IngestionGateTest do
  use ExUnit.Case, async: true

  alias SecretHub.Core.AccessAudit.IngestionGate

  setup do
    gate = start_supervised!({IngestionGate, name: nil, max_waiters: 2})
    %{gate: gate}
  end

  test "grants in order and rejects excess uploads without running their callbacks", %{gate: gate} do
    owner = hold(gate)
    assert_receive {:running, ^owner}, 1_000

    first = hold(gate)
    await_waiters(gate, 1)
    second = hold(gate)
    await_waiters(gate, 2)
    assert :busy = IngestionGate.run(fn -> flunk("overloaded callback") end, gate, 1_000)
    refute_received {:running, _}

    send(owner, :release)
    assert_receive {:running, ^first}, 1_000
    refute_received {:running, ^second}
    send(first, :release)
    assert_receive {:running, ^second}, 1_000
    send(second, :release)
    assert :done = IngestionGate.run(fn -> :done end, gate, 1_000)
  end

  test "removes a dead waiter and releases a dead owner's permit", %{gate: gate} do
    owner = hold(gate)
    assert_receive {:running, ^owner}, 1_000
    waiter = hold(gate)
    await_waiters(gate, 1)
    Process.exit(waiter, :kill)
    await_waiters(gate, 0)

    successor = hold(gate)
    await_waiters(gate, 1)
    Process.exit(owner, :kill)
    assert_receive {:running, ^successor}, 1_000
    send(successor, :release)
    assert :done = IngestionGate.run(fn -> :done end, gate, 1_000)
  end

  test "expired waiters immediately free queue space even when their channel stays alive", %{
    gate: gate
  } do
    owner = hold(gate)
    assert_receive {:running, ^owner}, 1_000
    assert :busy = IngestionGate.run(fn -> flunk("expired upload") end, gate)
    await_waiters(gate, 0)
    assert {:monitors, [{:process, ^owner}]} = Process.info(gate, :monitors)
    send(owner, :release)
    assert :done = IngestionGate.run(fn -> :done end, gate, 1_000)
  end

  test "a timed-out caller can retry even after a late grant", %{gate: gate} do
    :sys.suspend(gate)

    try do
      assert :busy = IngestionGate.run(fn -> flunk("expired upload") end, gate, 10)
    after
      :sys.resume(gate)
    end

    assert :done = IngestionGate.run(fn -> :done end, gate, 1_000)
    assert %{owners: [], waiting: []} = :sys.get_state(gate)
    assert {:monitors, []} = Process.info(gate, :monitors)
  end

  test "callback runs in the caller and releases the permit on exception", %{gate: gate} do
    caller = self()

    assert_raise RuntimeError, "failure", fn ->
      IngestionGate.run(
        fn ->
          assert self() == caller
          raise "failure"
        end,
        gate,
        1_000
      )
    end

    assert :done = IngestionGate.run(fn -> :done end, gate, 1_000)
    assert :busy = IngestionGate.run(fn -> flunk("missing gate") end, :missing_upload_gate)
  end

  test "multiple read slots are independent of the upload gate", %{gate: uploads} do
    reads =
      start_supervised!(Supervisor.child_spec({IngestionGate, name: nil, slots: 2}, id: :reads))

    a = hold(reads)
    b = hold(reads)
    assert_receive {:running, ^a}, 1_000
    assert_receive {:running, ^b}, 1_000
    c = hold(reads)
    await_waiters(reads, 1)
    assert :ok = IngestionGate.run(fn -> :ok end, uploads, 1_000)
    refute_received {:running, ^c}
    Process.exit(a, :kill)
    assert_receive {:running, ^c}, 1_000
    assert length(:sys.get_state(reads).owners) == 2
    send(b, :release)
    send(c, :release)
  end

  defp hold(gate) do
    parent = self()

    spawn(fn ->
      IngestionGate.run(
        fn ->
          send(parent, {:running, self()})

          receive do
            :release -> :ok
          after
            5_000 -> :expired
          end
        end,
        gate,
        5_000
      )
    end)
  end

  defp await_waiters(gate, count, tries \\ 100)
  defp await_waiters(_, _, 0), do: flunk("unexpected admission queue size")

  defp await_waiters(gate, count, tries) do
    if length(:sys.get_state(gate).waiting) != count do
      Process.sleep(5)
      await_waiters(gate, count, tries - 1)
    end
  end
end
