defmodule SecretHub.Core.Operator.Push.Outbox do
  @moduledoc """
  One durable delivery per pending object and subscribed device. The random
  delivery ID is the only application data sent to the provider. The endpoint
  revision is pinned at creation and no credentials are copied to a job.

  A lease is committed before network I/O. Crashes can cause duplicate sends,
  so retries keep the same opaque reference and stale owners cannot acknowledge
  another worker's attempt. The phone always reloads authoritative state.
  """
  import Ecto.Query

  alias SecretHub.Core.Agents.Enrollment
  alias SecretHub.Core.Operator.{Device, Operation, Pair, Push}
  alias SecretHub.Core.Operator.Push.{Delivery, Endpoint, Worker}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Schemas.{AgentEnrollment, CliAccessRequest}
  alias SecretHub.Shared.Schemas.SSH.Identity

  @attempts 6
  @lease_seconds 90
  @batch 10
  @pending ~w(queued leased)

  def insert(changeset, kind) when kind in ["agent", "cli"] do
    if Push.config() do
      Repo.transact(fn -> insert_and_notify(changeset, kind) end)
    else
      Repo.insert(changeset, log: false)
    end
  end

  defp insert_and_notify(changeset, kind) do
    with {:ok, row} <- Repo.insert(changeset, log: false) do
      enqueue(kind, row.id, Map.get(row, :decision_revision, 1))
      {:ok, row}
    end
  end

  def ssh_reported({:reported, id}), do: enqueue("ssh", id, 1)
  def ssh_reported(_), do: :ok

  defp enqueue(kind, id, generation) do
    if config = Push.config() do
      true = Repo.in_transaction?()
      at = now()

      rows =
        config
        |> eligible(at)
        |> select([e, d], {d.id, d.device_version, e.revision})
        |> Repo.all(log: false)
        |> Enum.map(fn {device_id, version, rev} ->
          %{
            id: Ecto.UUID.generate(),
            kind: kind,
            subject_id: id,
            generation: generation,
            device_id: device_id,
            device_version: version,
            endpoint_revision: rev,
            inserted_at: at,
            updated_at: at,
            next_at: at
          }
        end)

      {count, _} =
        Repo.insert_all(Delivery, rows,
          on_conflict: :nothing,
          conflict_target: [:kind, :subject_id, :device_id],
          log: false
        )

      if count > 0, do: wake()
    end

    :ok
  end

  # Styx may be restarting. Its minute sweep recovers missed wakeups.
  # Insert a normal, empty job through the current Repo connection so that
  # only a committed transaction makes it visible to worker processes.
  defp wake do
    Repo.insert!(Worker.new(%{}), log: false)
  end

  defp configured(providers) do
    Enum.reduce(providers, dynamic(false), fn {platform, provider}, scope ->
      dynamic([e], ^scope or (e.platform == ^platform and e.environment == ^provider.environment))
    end)
  end

  defp eligible(config, at) do
    from(e in Endpoint,
      join: d in Device,
      on: d.id == e.device_id,
      where: ^configured(config.providers),
      where:
        is_nil(e.disabled_at) and d.state == "active" and
          d.environment_id == ^config.environment_id and d.issuer_sha256 == ^config.issuer_sha256 and
          d.not_before <= ^at and d.not_after > ^at and
          "push.self" in d.capabilities and "inbox.read" in d.capabilities
    )
  end

  def drain(send_fun \\ &Push.deliver/3) do
    if !Repo.in_transaction?(), do: drain(@batch, send_fun)
    :ok
  end

  defp drain(0, _), do: :ok

  defp drain(left, send_fun) do
    with %{} = config <- Push.config(),
         false <- sealed?(),
         {:ok, %Delivery{} = row} <- claim() do
      outcome = dispatch(row, config, send_fun)
      finish(row, outcome)
      drain(left - 1, send_fun)
    end
  end

  defp sealed? do
    SealState.sealed?()
  catch
    :exit, _ -> true
  end

  defp claim do
    Repo.transaction(
      fn ->
        at = now()

        query =
          from(n in Delivery,
            where: n.state in @pending and n.next_at <= ^at,
            order_by: [n.next_at, n.id],
            limit: 1,
            lock: "FOR UPDATE SKIP LOCKED"
          )

        if row = Repo.one(query, log: false) do
          row
          |> Ecto.Changeset.change(
            state: "leased",
            attempts: row.attempts + 1,
            lease_id: Ecto.UUID.generate(),
            next_at: DateTime.add(at, @lease_seconds)
          )
          |> Repo.update!(log: false)
        end
      end,
      log: false
    )
  end

  defp dispatch(%{attempts: attempts}, _, _) when attempts > @attempts, do: :permanent

  defp dispatch(row, config, send_fun) do
    endpoint =
      from([e, d] in eligible(config, now()),
        where:
          d.id == ^row.device_id and d.device_version == ^row.device_version and
            e.revision == ^row.endpoint_revision,
        select: e
      )

    with %Endpoint{} = endpoint <- Repo.one(endpoint, log: false),
         true <- pending?(row) do
      send_fun.(endpoint, row.id, fn -> still_pending?(row, endpoint) end)
    else
      _ -> :discarded
    end
  rescue
    _ -> :retry
  catch
    _, _ -> :retry
  end

  # A cold provider cache may take seconds to authorize. A reclaimed
  # lease, a changed device version or a decision must invalidate this send.
  defp still_pending?(row, endpoint) do
    owner =
      from(n in Delivery,
        join: d in Device,
        on: d.id == n.device_id,
        where:
          n.id == ^row.id and n.lease_id == ^row.lease_id and n.next_at > ^now() and
            d.id == ^endpoint.device_id and d.device_version == ^row.device_version
      )

    Repo.exists?(owner, log: false) and pending?(row)
  end

  defp pending?(%{kind: "cli", subject_id: id}) do
    Repo.exists?(
      from(r in CliAccessRequest,
        where: r.id == ^id and r.status == :pending and r.expires_at > ^now()
      ),
      log: false
    )
  end

  defp pending?(%{kind: "agent", subject_id: id, generation: generation}) do
    Repo.exists?(
      from(e in AgentEnrollment,
        where:
          e.id == ^id and e.status == :pending_registered and e.expires_at > ^now() and
            e.decision_revision == ^generation and e.updated_at >= ^Enrollment.presence_cutoff()
      ),
      log: false
    )
  end

  defp pending?(%{kind: "ssh", subject_id: id}) do
    Repo.exists?(
      from(i in Identity,
        where: i.id == ^id and i.origin == "agent" and i.status == "pending"
      ),
      log: false
    )
  end

  defp pending?(_), do: false

  defp finish(row, outcome) do
    at = now()
    {state, delay} = next(outcome, row.attempts)
    attempts = if outcome == :paused, do: row.attempts - 1, else: row.attempts
    current = from(n in Delivery, where: n.id == ^row.id and n.lease_id == ^row.lease_id)

    {count, _} =
      Repo.update_all(
        current,
        [
          set: [
            state: state,
            next_at: DateTime.add(at, delay),
            updated_at: at,
            attempts: attempts,
            lease_id: nil
          ]
        ],
        log: false
      )

    if count == 1 do
      :telemetry.execute(
        [:secrethub, :operator, :push, :delivery],
        %{count: 1, age_seconds: age(row.inserted_at, at)},
        %{result: state}
      )
    end
  end

  defp next(:ok, _), do: {"sent", 0}
  defp next(:discarded, _), do: {"discarded", 0}
  defp next(:invalid_token, _), do: {"invalid_token", 0}
  defp next(:paused, _), do: {"queued", 60}
  defp next(:retry, n), do: next({:retry, 0}, n)

  defp next({:retry, floor}, n) when n < @attempts and is_integer(floor) and floor in 0..86_400 do
    base = 5 * Integer.pow(2, n - 1)
    {"queued", max(floor, base) + :rand.uniform(base)}
  end

  defp next(_, _), do: {"failed", 0}

  def sweep do
    at = now()
    # Never delete failed deliveries, unresolved contributions, or pairs
    # that are still referenced by managed devices.
    prune(
      from(n in Delivery,
        where:
          n.state in ["sent", "discarded", "invalid_token"] and
            n.updated_at < ^DateTime.add(at, -7, :day)
      ),
      Delivery
    )

    prune(
      from(o in Operation,
        where:
          o.state in ["applied", "rejected", "pending"] and
            o.expires_at < ^DateTime.add(at, -30, :day)
      ),
      Operation
    )

    prune(
      from(p in Pair,
        where:
          p.expires_at < ^DateTime.add(at, -1, :day) and
            p.id not in subquery(from(d in Device, select: d.pair_id))
      ),
      Pair
    )

    waiting = from(n in Delivery, where: n.state in @pending)
    {pending, oldest} = Repo.one(from(n in waiting, select: {count(), min(n.inserted_at)}))
    failed = Repo.aggregate(from(n in Delivery, where: n.state == "failed"), :count)

    :telemetry.execute(
      [:secrethub, :operator, :push, :backlog],
      %{pending: pending, failed: failed, oldest_seconds: age(oldest, at)},
      %{}
    )
  end

  defp prune(query, schema) do
    ids = from(q in query, select: q.id, limit: 500, lock: "FOR UPDATE SKIP LOCKED")
    Repo.delete_all(from(q in schema, where: q.id in subquery(ids)), log: false)
  end

  defp now, do: DateTime.utc_now(:second)
  defp age(nil, _), do: 0
  defp age(time, at), do: max(0, DateTime.diff(at, time))
end
