defmodule SecretHub.Core.PKI.External.Guard do
  @moduledoc """
  Deployment-owned monotonic witness, outside the PostgreSQL backup set.
  A write happens under the policy lock before commit. A lost commit can
  leave the witness ahead. Refuse further issuance until reconciled.
  """
  alias SecretHub.Core.PKI.External.{Policy, Profile}
  alias SecretHub.Core.Repo

  def settings, do: Application.get_env(:secrethub_core, :external_pki, %{})

  def enabled? do
    case settings() do
      %{enabled: true, environment_id: env, directory: dir}
      when is_binary(dir) and is_binary(env) ->
        Regex.match?(~r/\A[a-z][a-z0-9-]{0,23}\z/, env) and Path.type(dir) == :absolute and
          File.dir?(dir)

      _ ->
        false
    end
  end

  def environment, do: Map.get(settings(), :environment_id)

  def configured?(%Policy{} = policy) do
    enabled?() and (policy.mode == "legacy" or policy.environment_id == environment()) and
      compatible?(policy)
  end

  def compatible?(%Policy{version: 1, mode: "legacy", revision: 0}) do
    case settings()[:directory] do
      nil -> true
      dir when is_binary(dir) -> File.dir?(dir) and File.lstat(path(dir)) == {:error, :enoent}
      _ -> false
    end
  end

  def compatible?(%Policy{version: 1, mode: mode} = p)
      when mode in ["staging", "external_required"] do
    case settings()[:directory] do
      dir when is_binary(dir) ->
        target = path(dir)

        match?({:ok, %File.Stat{type: :regular}}, File.lstat(target)) and
          File.read(target) == {:ok, render(p)}

      _ ->
        false
    end
  end

  def compatible?(_), do: false

  defp path(dir), do: Path.join(dir, "issuance-v1")

  defp render(p) do
    Enum.join(
      [
        p.version,
        p.environment_id,
        p.revision,
        p.mode,
        p.active_request_id || "-",
        p.halted,
        p.checkpoint
      ],
      " "
    ) <> "\n"
  end

  def advance(policy, action, attrs, evidence) do
    checkpoint =
      Profile.digest(
        :erlang.term_to_binary({policy.checkpoint, action, attrs, evidence}, [:deterministic])
      )

    policy
    |> Ecto.Changeset.change(
      Map.merge(attrs, %{checkpoint: checkpoint, revision: policy.revision + 1})
    )
    |> Repo.update!()
  end

  def publish!(policy) do
    target = path(settings().directory)
    tmp = target <> "." <> Ecto.UUID.generate()

    try do
      File.write!(tmp, render(policy), [:exclusive, :sync])
      File.rename!(tmp, target)
      sync_directory!(Path.dirname(target))
    after
      File.rm(tmp)
    end
  end

  # Persist the rename too. Surface unsupported directory sync as a storage
  # failure instead of committing a policy we cannot durably witness.
  defp sync_directory!(dir) do
    case :file.open(dir, [:read, :raw, :directory]) do
      {:ok, handle} ->
        try do
          case :file.sync(handle) do
            :ok -> :ok
            {:error, reason} -> raise File.Error, reason: reason, action: "sync", path: dir
          end
        after
          :file.close(handle)
        end

      {:error, reason} ->
        raise File.Error, reason: reason, action: "open", path: dir
    end
  end

  # A disabled integration may still boot to allow independent admin recovery.
  # Issuance checks mode and witness on every operation, including after boot.
  def child_spec(_), do: %{id: __MODULE__, start: {__MODULE__, :check, []}}

  def check do
    case Repo.get(Policy, 1) do
      %Policy{version: 1} = p ->
        unless compatible?(p) do
          require Logger
          Logger.error("external PKI witness mismatch, issuance disabled")
        end

        :ignore

      _ ->
        {:error, :unsupported_issuance_policy}
    end
  end
end
