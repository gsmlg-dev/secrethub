defmodule SecretHub.Core.Operator.Push.Worker do
  @moduledoc "Durable Styx wakeups. Jobs contain no device, request or token data."
  use Styx.Worker, queue: :operator_push, max_attempts: 1

  alias SecretHub.Core.Operator.Push
  alias SecretHub.Core.Operator.Push.Outbox
  alias SecretHub.Core.Repo

  def configure(config) do
    config
    |> Keyword.update!(:queues, &Keyword.put(&1, :operator_push, 2))
    |> Keyword.update!(:plugins, fn plugins ->
      Keyword.update!(plugins, Styx.Plugins.Cron, fn cron ->
        Keyword.update!(cron, :crontab, fn entries ->
          [{"* * * * *", __MODULE__, args: %{sweep: true}} | entries]
        end)
      end)
    end)
  end

  @impl Styx.Worker
  def perform(%Styx.Job{args: args}) do
    if Push.config() && !Repo.in_transaction?() do
      if args["sweep"], do: Outbox.sweep()
      Outbox.drain()
    end

    :ok
  end
end
