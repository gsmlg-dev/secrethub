defmodule SecretHub.Core.Vault.OperatorSealStateTest do
  use SecretHub.Core.DataCase, async: false

  import ExUnit.CaptureLog

  alias SecretHub.Core.Audit
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Shamir
  alias SecretHub.Shared.Schemas.{AuditLog, VaultConfig}

  @node_ref "core-test"

  setup do
    start_vault()
    :ok
  end

  test "operator projection is opt-in and keeps the public status shape intact" do
    before = SealState.operator_status()
    assert before.state == :not_initialized
    assert before.share_generation == nil
    assert {:ok, [first | _]} = SealState.initialize(5, 3)
    current = SealState.operator_status()
    assert current.epoch != before.epoch
    assert current.node_ref == @node_ref
    assert current.revision == 0
    assert current.share_generation == Base.url_encode64(first.share_set_id, padding: false)
    fields = [:epoch, :revision, :node_ref, :share_generation]
    assert Map.drop(current, fields) == SealState.status()
    assert Map.take(SealState.status(), fields) == %{}
    refute inspect(current) =~ Shamir.encode_share(first)

    stop_supervised!(SealState)
    start_vault(nil)
    assert SealState.operator_status().share_generation == nil
    assert {:error, :unavailable} = contribute(operation(), first)
  end

  test "Web and mobile share one threshold, with a single final audit and a safe receipt" do
    assert {:ok, [a, b, c | _]} = SealState.initialize(5, 3)
    first = operation("device-1")
    assert {:ok, %{sealed: true, progress: 1, threshold: 3, revision: 1}} = contribute(first, a)
    old = operation("device-2")
    assert {:ok, %{sealed: true, progress: 2}} = SealState.unseal(b)
    assert {:error, :stale} = contribute(old, c)
    assert %{progress: 2, revision: 2, epoch: epoch} = SealState.operator_status()
    assert epoch == first.epoch

    parent = self()

    callback = fn result ->
      send(parent, {:receipt, Repo.in_transaction?(), result})
      {:ok, :stored}
    end

    assert {:ok, receipt} = contribute(operation("device-2"), c, callback)
    assert receipt == %{sealed: false, progress: 3, threshold: 3, revision: 3}
    assert_received {:receipt, true, {:ok, ^receipt}}
    assert unseal_audits() == 1
    assert {:ok, :valid} = Audit.verify_chain()
    assert {:ok, _} = SealState.get_master_key()
    assert %{state: :unsealed, share_generation: nil, progress: 0} = SealState.operator_status()
    assert {:error, :unavailable} = contribute(operation(), a)
    assert unseal_audits() == 1
  end

  test "one-share threshold still requires an authenticated envelope and durable evidence" do
    assert {:ok, [a | _]} = SealState.initialize(3, 1)

    assert {:ok, %{sealed: false, progress: 1, threshold: 1, revision: 1}} =
             contribute(operation(), a)

    assert unseal_audits() == 1
    assert {:ok, _} = SealState.get_master_key()
  end

  test "replays, duplicates, stale versions and malformed submissions preserve progress" do
    assert {:ok, [a, b, c | _]} = SealState.initialize(5, 3)
    accepted = operation("device-1")
    assert {:ok, _} = contribute(accepted, a)
    current = SealState.operator_status()
    op = operation("device-2")
    parent = self()

    for {request, input, reason} <- [
          {accepted, b, :duplicate_operation},
          {operation("device-1"), b, :duplicate_device},
          {op, a, :duplicate_coordinate},
          {%{op | node_ref: "another"}, b, :stale},
          {%{op | epoch: Ecto.UUID.generate()}, b, :stale},
          {%{op | revision: 0}, b, :stale},
          {%{op | share_generation: "other"}, b, :stale},
          {op, %{b | share_set_id: :crypto.strong_rand_bytes(16)}, :stale},
          {op, "malformed", :invalid_share},
          {op, Shamir.encode_share(b) <> "=", :invalid_share}
        ] do
      assert {:error, ^reason} =
               contribute(request, input, fn rejected ->
                 send(parent, {:rejected, rejected})
                 :ok
               end)

      assert_received {:rejected, {:error, ^reason}}
      assert SealState.operator_status() == current
    end

    assert {:ok, %{progress: 2}} = SealState.unseal(b)
    assert {:ok, %{sealed: false}} = SealState.unseal(c)
    assert unseal_audits() == 1
  end

  test "only one concurrent operation can consume the same revision" do
    assert {:ok, [first, second | _]} = SealState.initialize(5, 3)
    proposals = [{operation("a"), first}, {operation("b"), second}]

    results =
      proposals
      |> Task.async_stream(fn {op, share} -> contribute(op, share) end)
      |> Enum.map(fn {:ok, result} -> result end)

    assert Enum.count(results, &match?({:ok, %{progress: 1}}, &1)) == 1
    assert Enum.count(results, &(&1 == {:error, :stale})) == 1
    assert %{state: :sealed, progress: 1, revision: 1} = SealState.operator_status()
  end

  test "Web reset and authenticated unseal failure rotate the epoch and clear membership" do
    assert {:ok, [a, b, c | _]} = SealState.initialize(5, 3)
    assert {:ok, _} = contribute(operation("device-1"), a)
    first = SealState.operator_status()
    assert {:error, _} = SealState.unseal(a)
    assert_fresh_epoch(first)

    assert {:ok, _} = contribute(operation("device-1"), a)
    assert {:ok, _} = SealState.unseal(b)
    second = SealState.operator_status()

    assert {:ok, [_, _, different | _]} =
             Shamir.split(:crypto.strong_rand_bytes(32), 5, 3, c.share_set_id)

    assert {:error, :invalid_share} = contribute(operation(), different)
    assert_fresh_epoch(second)
    assert {:error, :sealed} = SealState.get_master_key()
    assert unseal_audits() == 0
    assert {:ok, %{progress: 1}} = contribute(operation("device-1"), a)
  end

  test "failed receipt rolls back its writes and does not publish progress or key" do
    assert {:ok, [a, b | _]} = SealState.initialize(3, 2)
    Repo.query!("CREATE TEMP TABLE operator_test_receipt (accepted boolean)")

    failed = fn _ ->
      Repo.query!("INSERT INTO operator_test_receipt VALUES (TRUE)")
      {:error, :refused}
    end

    initial = SealState.operator_status()
    assert {:error, :persistence_failed} = contribute(operation(), a, failed)
    assert SealState.operator_status() == initial
    assert {:ok, _} = contribute(operation(), a)
    partial = SealState.operator_status()
    assert {:error, :persistence_failed} = contribute(operation(), b, failed)
    assert SealState.operator_status() == partial
    assert Repo.query!("SELECT * FROM operator_test_receipt").rows == []
    assert {:error, :sealed} = SealState.get_master_key()
    assert unseal_audits() == 0
    assert {:ok, %{sealed: false}} = contribute(operation(), b)
  end

  test "failed final Vault audit also rolls back the callback receipt" do
    assert {:ok, [a | _]} = SealState.initialize(2, 1)
    Repo.query!("CREATE TEMP TABLE operator_test_receipt (accepted boolean)")
    prior = Application.fetch_env(:secrethub_core, :audit_hmac_key_id)
    Application.put_env(:secrethub_core, :audit_hmac_key_id, "invalid/key/id")

    on_exit(fn ->
      case prior do
        {:ok, id} -> Application.put_env(:secrethub_core, :audit_hmac_key_id, id)
        :error -> Application.delete_env(:secrethub_core, :audit_hmac_key_id)
      end
    end)

    callback = fn _ -> Repo.query("INSERT INTO operator_test_receipt VALUES (TRUE)") end
    assert {:error, :persistence_failed} = contribute(operation(), a, callback)
    assert Repo.query!("SELECT * FROM operator_test_receipt").rows == []
    assert {:error, :sealed} = SealState.get_master_key()
    assert unseal_audits() == 0
  end

  test "persistence failures are sanitized, including raised exceptions, throws and exits" do
    assert {:ok, [a | _]} = SealState.initialize(3, 2)
    encoded = Shamir.encode_share(a)
    initial = SealState.operator_status()

    logs =
      capture_log(fn ->
        for callback <- [
              fn _ -> raise encoded end,
              fn _ -> throw(encoded) end,
              fn _ -> exit(encoded) end,
              fn _ -> Repo.rollback(encoded) end
            ] do
          assert {:error, :persistence_failed} = contribute(operation(), a, callback)
          assert SealState.operator_status() == initial
        end
      end)

    refute logs =~ encoded
    refute logs =~ inspect(a.value)
    assert {:ok, %{progress: 1}} = contribute(operation(), a)
  end

  test "restart invalidates previous epoch and never replays accepted operations" do
    assert {:ok, [a, b | _]} = SealState.initialize(3, 2)
    assert {:ok, _} = contribute(operation(), a)
    old = SealState.operator_status()
    pending = operation()
    stop_supervised!(SealState)
    assert {:error, :unknown} = contribute(pending, b)
    start_vault()
    assert_fresh_epoch(old)
    assert {:error, :stale} = contribute(pending, b)
    assert {:error, :sealed} = SealState.get_master_key()
    assert {:ok, %{progress: 1}} = contribute(operation(), b)
  end

  test "a changed durable configuration fails closed without releasing the key" do
    assert {:ok, [a, b | _]} = SealState.initialize(3, 2)
    assert {:ok, _} = contribute(operation(), a)
    old = operation()
    Repo.update_all(VaultConfig, set: [share_set_id: :crypto.strong_rand_bytes(16)])
    assert {:error, :unavailable} = contribute(old, b)

    assert %{state: :unavailable, progress: 0, share_generation: nil, epoch: epoch} =
             SealState.operator_status()

    refute epoch == old.epoch
    assert unseal_audits() == 0
  end

  test "a caller holding a transaction cannot re-enter the server" do
    assert {:ok, [a | _]} = SealState.initialize(3, 2)
    op = operation()
    assert {:ok, {:error, :persistence_failed}} = Repo.transaction(fn -> contribute(op, a) end)
    assert SealState.operator_status().progress == 0
  end

  test "server death during dispatch returns unknown without exposing or replaying the share" do
    assert {:ok, [share | _]} = SealState.initialize(3, 2)
    encoded = Shamir.encode_share(share)
    op = operation()
    pending = self()
    server = Process.whereis(SealState)
    :sys.suspend(server)

    logs =
      capture_log(fn ->
        task =
          Task.async(fn ->
            contribute(op, encoded, fn _ -> send(pending, :persisted) end)
          end)

        await_queued(server, 200)
        Process.exit(server, :kill)
        assert Task.await(task) == {:error, :unknown}
        await_restarted(server, 200)
        await_loaded(200)
      end)

    refute logs =~ encoded
    refute logs =~ inspect(share.value)
    refute_received :persisted
    assert_fresh_epoch(op)
  end

  defp await_queued(_, 0), do: flunk("operation did not reach the server")

  defp await_queued(server, attempts) do
    if Process.info(server, :message_queue_len) == {:message_queue_len, 0} do
      Process.sleep(5)
      await_queued(server, attempts - 1)
    end
  end

  defp await_restarted(_, 0), do: flunk("Vault did not restart")

  defp await_restarted(server, attempts) do
    if Process.whereis(SealState) in [server, nil] do
      Process.sleep(5)
      await_restarted(server, attempts - 1)
    end
  end

  defp operation(device \\ Ecto.UUID.generate()) do
    SealState.operator_status()
    |> Map.take([:epoch, :revision, :share_generation, :node_ref])
    |> Map.merge(%{device_id: device, operation_id: Ecto.UUID.generate()})
  end

  defp contribute(op, share, persist \\ fn _ -> :ok end) do
    encoded = if is_binary(share), do: share, else: Shamir.encode_share(share)
    SealState.operator_contribute(op, encoded, persist)
  end

  defp assert_fresh_epoch(old) do
    current = SealState.operator_status()
    assert current.epoch != old.epoch
    assert current.share_generation == old.share_generation
    assert current.revision == 0
    assert current.progress == 0
  end

  defp unseal_audits do
    Repo.aggregate(from(log in AuditLog, where: log.event_type == "vault_unsealed"), :count)
  end

  defp start_vault(node_ref \\ @node_ref) do
    start_supervised!({SealState, operator_node_ref: node_ref})
    await_loaded(200)
  end

  defp await_loaded(0), do: flunk("Vault did not finish loading")

  defp await_loaded(attempts) do
    if SealState.status().state == :loading do
      Process.sleep(5)
      await_loaded(attempts - 1)
    end
  end
end
