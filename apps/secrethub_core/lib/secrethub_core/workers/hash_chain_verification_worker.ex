defmodule SecretHub.Core.Workers.HashChainVerificationWorker do
  @moduledoc """
  Styx worker for verifying audit log hash chain integrity.

  Always verify the full chain. A partial batch cannot independently prove
  its predecessor, and pruned entries require signed checkpoints. The same
  verifier handles routine checks and release-time key rotation.

  Only enqueue this job if the Core Styx instance has a verification queue.
  The release-time check does not need Styx or a running Core service.
  """

  use Styx.Worker,
    queue: :verification,
    max_attempts: 1,
    priority: 2

  require Logger

  alias SecretHub.Core.Alerting
  alias SecretHub.Core.Audit

  @impl Styx.Worker
  def perform(%Styx.Job{}) do
    case Audit.verify_chain() do
      {:ok, :valid} ->
        Logger.info("Audit chain verification passed")
        :ok

      {:error, _reason} ->
        Logger.critical("Audit chain verification failed")

        Alerting.create_anomaly_alert(%{
          triggered_at: DateTime.utc_now() |> DateTime.truncate(:second),
          severity: :critical,
          description: "Audit chain verification failed. Check retained records and signing keys."
        })

        {:error, :audit_verification_failed}
    end
  end

  @doc "Queue a full verification covering the requested range."
  def verify_range(from_id, to_id) do
    Styx.insert(SecretHub.Core.Styx, new(%{from_id: from_id, to_id: to_id}))
  end
end
