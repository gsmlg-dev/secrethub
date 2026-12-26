defmodule SecretHub.Core.Operator.PushOutboxTest do
  use ExUnit.Case, async: false
  @moduletag timeout: 120_000
  import Ecto.Query
  alias SecretHub.Core.Agents.Enrollment
  alias SecretHub.Core.Auth.CliAccess
  alias SecretHub.Core.Operator.{Device, Operation, Pair, Proof}
  alias SecretHub.Core.Operator.Push.{Delivery, Endpoint, Outbox, Worker}
  alias SecretHub.Core.PKI.CSR
  alias SecretHub.Core.{Repo, RuntimeDatabaseFixture, SSH}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{Agent, AuditLog, Certificate, CliAccessRequest}
  alias SecretHub.Shared.SSH.Key

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup tags do
    RuntimeDatabaseFixture.setup(tags, default_repo: !!tags[:styx])
    previous = Application.get_env(:secrethub_core, :operator_push)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:secrethub_core, :operator_push, previous),
        else: Application.delete_env(:secrethub_core, :operator_push)
    end)

    Application.put_env(:secrethub_core, :operator_push, %{
      environment_id: "test",
      issuer_sha256: Proof.hex("test"),
      providers: %{"ios" => %{environment: "sandbox"}}
    })

    repo = if tags[:styx], do: Repo, else: RuntimeDatabaseFixture.VaultRepo
    start_supervised!({SealState, repo: repo})
    await_state(1000)
    {:ok, [share]} = SealState.initialize(1, 1)
    if !tags[:sealed], do: SealState.unseal(share)
    %{endpoint: subscribe(), share: share}
  end

  defp await_state(0), do: flunk("Vault not ready")

  defp await_state(n) do
    if SealState.status().state != :not_initialized do
      Process.sleep(10)
      await_state(n - 1)
    end
  end

  defp pair do
    Repo.insert!(%Pair{
      environment_id: "test",
      nonce: uuid(),
      invitation_sha256: digest(),
      origin: "https://operator.test",
      root_sha256: digest(),
      state: "active",
      expires_at: ago(2)
    })
  end

  defp subscribe(changes \\ %{}) do
    d = %Device{
      pair_id: pair().id,
      environment_id: "test",
      label: "test",
      state: "active",
      device_version: 1,
      capabilities: ~w(status.read inbox.read push.self),
      leaf_sha256: digest(),
      issuer_sha256: Proof.hex("test"),
      kt_sha256: digest(),
      key_id: digest(),
      ka_spki: <<1>>,
      not_before: ago(50),
      not_after: ago(-3600)
    }

    d = Repo.insert!(struct!(d, changes))

    Repo.insert!(%Endpoint{
      device_id: d.id,
      platform: "ios",
      environment: "sandbox",
      app_id: "app.gsmlg.secrethub",
      revision: uuid(),
      token_sha256: digest(),
      token_ciphertext: <<1>>,
      key_version: 1
    })
  end

  defp uuid, do: Ecto.UUID.generate()
  defp digest, do: Proof.hex(uuid())
  defp ago(seconds), do: DateTime.add(DateTime.utc_now(:second), -seconds)

  defp cli do
    {:ok, r} = CliAccess.create_request(%{"client_name" => "private-sentinel"}, "192.0.2.1")
    r
  end

  defp due do
    Repo.update_all(Delivery, set: [next_at: ago(1)])
  end

  defp sender(result) do
    parent = self()

    fn endpoint, id, _ready? ->
      send(parent, {:attempt, endpoint.id, id})
      result
    end
  end

  @tag :styx
  test "a committed wakeup survives restart of the Core Styx queue" do
    options =
      Application.fetch_env!(:secrethub_core, SecretHub.Core.Styx)
      |> Keyword.merge(
        testing: :disabled,
        peer: false,
        queues: [ssh: 1],
        plugins: [{Styx.Plugins.Cron, crontab: []}]
      )
      |> Worker.configure()

    assert options[:queues][:operator_push] == 2
    assert options[:queues][:ssh] == 1

    assert [{"* * * * *", Worker, args: %{sweep: true}}] =
             options[:plugins][Styx.Plugins.Cron][:crontab]

    options = Keyword.put(options, :plugins, false)
    paused = Keyword.put(options, :queues, operator_push: [limit: 1, paused: true])
    {:ok, first} = Styx.start_link(paused)
    Process.unlink(first)
    request = cli()
    assert Repo.one!(Styx.Job).state == "available"
    assert {:ok, _} = CliAccess.reject_request(request.id, "admin")
    Supervisor.stop(first)
    {:ok, second} = Styx.start_link(Keyword.put(options, :queues, operator_push: 1))
    Process.unlink(second)
    on_exit(fn -> if Process.alive?(second), do: Supervisor.stop(second) end)

    assert Enum.any?(1..100, fn _ ->
             Process.sleep(100)
             Repo.one!(Styx.Job).state == "completed"
           end)

    assert Repo.one!(Delivery).state == "discarded"
  end

  test "delivery and the empty Core Styx wakeup are atomic with creation" do
    assert {:error, :undo} =
             Repo.transaction(fn ->
               request = cli()
               assert Repo.one!(Delivery).subject_id == request.id
               assert %Styx.Job{args: %{}, queue: "operator_push"} = Repo.one!(Styx.Job)
               Outbox.drain(sender(:ok))
               Repo.rollback(:undo)
             end)

    refute_received {:attempt, _, _}
    refute Repo.exists?(Delivery)
    refute Repo.exists?(Styx.Job)
    refute Repo.exists?(CliAccessRequest)

    Application.delete_env(:secrethub_core, :operator_push)
    cli()
    refute Repo.exists?(Delivery)
    refute Repo.exists?(Styx.Job)
  end

  test "only eligible recipients, no polling data, no routing a stale binding", %{endpoint: first} do
    second = subscribe()
    Repo.update!(Ecto.Changeset.change(subscribe(), environment: "production"))
    Repo.update!(Ecto.Changeset.change(subscribe(), platform: "android"))
    subscribe(%{issuer_sha256: digest()})
    subscribe(%{environment_id: "another"})
    subscribe(%{state: "revoked"})
    subscribe(%{not_after: ago(5)})
    subscribe(%{capabilities: ~w(status.read push.self)})
    subscribe(%{capabilities: ~w(status.read inbox.read)})
    request = cli()
    rows = Repo.all(Delivery)
    assert length(rows) == 2

    for marker <- [
          request.request_id,
          request.user_code,
          first.token_sha256,
          "private-sentinel",
          "192.0.2.1"
        ] do
      refute inspect(rows) =~ marker
    end

    Repo.update!(Ecto.Changeset.change(first, revision: uuid()))
    Outbox.drain(sender(:ok))
    assert_received {:attempt, endpoint, _}
    assert endpoint == second.id
    refute_received {:attempt, _, _}
    assert Enum.sort(Enum.map(Repo.all(Delivery), & &1.state)) == ["discarded", "sent"]
  end

  @tag :sealed
  test "sealed Vault, decision, expiration and device revocation suppress delivery", %{
    share: share,
    endpoint: ep
  } do
    request = cli()
    expired = cli()
    Outbox.drain(sender(:ok))
    assert Enum.all?(Repo.all(Delivery), &(&1.attempts == 0))
    {:ok, _} = CliAccess.reject_request(request.id, "admin")
    Repo.update!(Ecto.Changeset.change(expired, expires_at: ago(1)))
    unless SealState.sealed?(), do: flunk("expected sealed Vault")
    {:ok, _} = SealState.unseal(share)
    Outbox.drain(sender(:ok))
    new = cli()
    {:ok, _} = CliAccess.revoke_request(new.id, "admin")

    assert Repo.one!(
             from(a in AuditLog,
               where: a.event_type == "approle_token_revoked",
               select: a.event_data
             )
           ) ==
             %{"cli_access_request_id" => new.id}

    cli()
    Repo.update_all(from(d in Device, where: d.id == ^ep.device_id), set: [state: "revoked"])
    Outbox.drain(sender(:ok))
    refute_received {:attempt, _, _}
    assert Enum.all?(Repo.all(Delivery), &(&1.state == "discarded"))
  end

  test "a decision during provider authorization cancels the leased delivery" do
    request = cli()

    Outbox.drain(fn _, _, ready? ->
      {:ok, _} = CliAccess.reject_request(request.id, "admin")
      if ready?.(), do: :ok, else: :discarded
    end)

    assert %{state: "discarded", attempts: 1} = Repo.one!(Delivery)
  end

  test "provider failures have bounded retries, respect minimum delay and reveal no exception data" do
    cli()
    Outbox.drain(fn _, _, _ -> raise "private-sentinel" end)
    assert %{state: "queued", attempts: 1} = Repo.one!(Delivery)
    due()
    start = ago(0)
    Outbox.drain(sender({:retry, 1200}))
    assert DateTime.diff(Repo.one!(Delivery).next_at, start) >= 1200

    for _ <- 3..6 do
      due()
      Outbox.drain(sender(:retry))
    end

    due()
    Outbox.drain(sender(:ok))
    assert %{state: "failed", attempts: 6} = Repo.one!(Delivery)
  end

  test "concurrent workers skip a live lease and recover a dead worker without late overwrite" do
    cli()
    parent = self()
    repo = Repo.get_dynamic_repo()

    task =
      Task.async(fn ->
        Repo.put_dynamic_repo(repo)

        Outbox.drain(fn _, ref, _ ->
          send(parent, {:sending, ref, Repo.in_transaction?()})

          receive do
            :return -> :retry
          after
            5000 -> :permanent
          end
        end)
      end)

    assert_receive {:sending, id, false}, 5000
    Outbox.drain(sender(:ok))
    refute_received {:attempt, _, _}
    due()
    Outbox.drain(sender(:ok))
    assert_received {:attempt, _, ^id}
    send(task.pid, :return)
    Task.await(task)
    assert %{state: "sent", attempts: 2} = Repo.one!(Delivery)
  end

  test "Agent heartbeats never duplicate reminders, reset invalidates the original" do
    public = X509.PrivateKey.new_rsa(2048) |> X509.PublicKey.derive()

    attrs = %{
      hostname: "a",
      machine_id: "m",
      ssh_host_key_algorithm: "rsa",
      ssh_host_key_fingerprint: CSR.ssh_fingerprint(public),
      ssh_host_public_key:
        :ssh_file.encode([{public, []}], :openssh_key) |> IO.iodata_to_binary() |> String.trim()
    }

    {:ok, %{enrollment: e, pending_token: token}} = Enrollment.create_pending(attrs)
    assert {:ok, _} = Enrollment.status(e.id, token)
    assert {:ok, _} = Enrollment.status(e.id, token)
    assert %{kind: "agent"} = Repo.one!(Delivery)
    {:ok, _} = Enrollment.reset(e.id)
    Outbox.drain(sender(:ok))
    refute_received {:attempt, _, _}
    assert Repo.one!(Delivery).state == "discarded"
  end

  test "only the first SSH identity report creates a delivery" do
    cert =
      Repo.insert!(%Certificate{
        serial_number: uuid(),
        fingerprint: uuid(),
        certificate_pem: "fixture",
        subject: "src",
        issuer: "fixture",
        common_name: "src",
        cert_type: :agent_client,
        entity_type: "agent",
        entity_id: "src",
        valid_from: ago(1),
        valid_until: ago(-3600)
      })

    Repo.insert!(%Agent{
      agent_id: "src",
      name: "src",
      status: :trusted_connected,
      certificate_id: cert.id,
      runtime_capabilities: ["ssh_lookup_v1", "ssh_signing_v1"]
    })

    {:ok, key} = Key.generate("ed25519")

    for _ <- 1..2 do
      assert {:ok, _} =
               SSH.runtime_operation(
                 %{agent_id: "src", certificate_id: cert.id},
                 "identity_report",
                 %{
                   "uid" => 1001,
                   "username" => "operator",
                   "generation" => 1,
                   "public_key" => key.public.public_line
                 }
               )
    end

    assert %{kind: "ssh"} = Repo.one!(Delivery)
    Outbox.drain(sender(:invalid_token))
    assert %{state: "invalid_token"} = Repo.one!(Delivery)
  end

  test "sweep preserves unresolved receipts, failed deliveries and paired devices", %{
    endpoint: ep
  } do
    too_old = ago(32 * 86_400)

    for state <- ~w(applied rejected pending accepted unknown) do
      Repo.insert!(%Operation{
        device_id: ep.device_id,
        device_version: 1,
        client_operation_id: uuid(),
        action: "device.activate",
        signing_hash: <<1>>,
        state: state,
        expires_at: too_old
      })
    end

    cli()
    Outbox.drain(sender(:permanent))
    cli()
    Outbox.drain(sender(:ok))
    pair()
    Repo.update_all(Delivery, set: [updated_at: too_old])
    Repo.update_all(Pair, set: [expires_at: too_old])
    assert :ok = Worker.perform(%Styx.Job{args: %{"sweep" => true}})
    assert Repo.one!(Delivery).state == "failed"
    assert Repo.aggregate(Pair, :count) == 1
    assert Enum.sort(Enum.map(Repo.all(Operation), & &1.state)) == ["accepted", "unknown"]
  end
end
