defmodule SecretHub.Core.Operator.Push do
  @moduledoc """
  Per-device notification destinations. Only the signed commitment is in
  the challenge. Token plaintext never enters a receipt, audit or job.
  """
  import Ecto.Query
  alias Ecto.Changeset
  alias SecretHub.Core.Operator.{Authorizations, Device, Proof}
  alias SecretHub.Core.Operator.Push.{Endpoint, Provider}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption

  @app "app.gsmlg.secrethub"
  @version 1
  @actions ~w(push.bind push.unbind)

  def config, do: Application.get_env(:secrethub_core, :operator_push)
  def action?(action), do: action in @actions

  defp access(%{authorizations: true, push_enabled: true}, %Device{state: "active"} = d) do
    with true <- "push.self" in d.capabilities and "inbox.read" in d.capabilities,
         %{environment_id: env, issuer_sha256: issuer, providers: providers} <- config(),
         true <- env == d.environment_id and issuer == d.issuer_sha256 do
      {:ok, providers}
    else
      _ -> {:error, :forbidden}
    end
  end

  defp access(_, _), do: {:error, :forbidden}

  def status(c, d) do
    with {:ok, providers} <- access(c, d),
         epoch when is_binary(epoch) <- Authorizations.snapshot() do
      {:ok, view(d, providers, false)}
    else
      nil -> {:error, :vault_sealed}
      error -> error
    end
  end

  defp view(d, providers, lock?) do
    query = from(e in Endpoint, where: e.device_id == ^d.id)
    row = Repo.one(if(lock?, do: lock(query, "FOR UPDATE"), else: query), log: false)
    current = if row && is_nil(row.disabled_at), do: row

    profile = %{
      ios: get_in(providers, ["ios", :environment]),
      android: get_in(providers, ["android", :environment])
    }

    revision = {1, d.id, d.push_generation, row && row.revision, row && row.disabled_at, profile}

    Map.merge(profile, %{
      revision: Proof.hex(:erlang.term_to_binary(revision, [:deterministic])),
      state: if(current, do: "bound", else: "unbound"),
      platform: current && current.platform,
      environment: current && current.environment,
      token_sha256: current && current.token_sha256
    })
  end

  # Both calls are serialized by the same device lock as enrollment, revocation
  # and the corresponding receipt. The generation prevents unbound/bound ABA.
  def plan!(c, d, action, params, epoch) do
    providers =
      case access(c, d) do
        {:ok, providers} -> providers
        _ -> Repo.rollback(:forbidden)
      end

    ensure!(is_binary(epoch), :vault_sealed)
    status = view(d, providers, true)
    {options, platform, environment} = destination!(action, params["options"], status, providers)

    intent = %{
      action: action,
      target: %{kind: "device", id: d.id},
      expected_revision: %{revision: status.revision},
      options: options,
      preview: %{state: status.state, platform: platform, app_id: @app, environment: environment}
    }

    %{intent: intent, epoch: epoch, expires_at: nil}
  end

  defp destination!("push.unbind", opts, status, _) when opts == %{} do
    ensure!(status.state == "bound", :stale_revision)
    {%{}, status.platform, status.environment}
  end

  defp destination!(
         "push.bind",
         %{"platform" => platform, "app_id" => @app, "environment" => env, "token_sha256" => hash} =
           opts,
         _,
         providers
       )
       when map_size(opts) == 4 and platform in ["ios", "android"] and
              env in ["sandbox", "production"] and is_binary(hash) do
    ensure!(get_in(providers, [platform, :environment]) == env, :forbidden)
    ensure!(Regex.match?(~r/\A[0-9a-f]{64}\z/, hash), :invalid_request)
    {opts, platform, env}
  end

  defp destination!(_, _, _, _), do: Repo.rollback(:invalid_request)

  # Obtain Vault material outside the transaction. The authenticated envelope
  # embeds the owner and every routing field so moving ciphertext cannot
  # redirect an existing approval to another provider, device or environment.
  def prepare(%{"action" => "push.bind", "options" => options}, token, d) do
    with true <- valid_token?(options["platform"], token),
         true <- Proof.hex(token) == options["token_sha256"],
         {:ok, key} <- SealState.get_master_key() do
      destination = %Endpoint{
        device_id: d.id,
        revision: Ecto.UUID.generate(),
        token_sha256: options["token_sha256"],
        platform: options["platform"],
        environment: options["environment"],
        app_id: @app,
        key_version: @version
      }

      bytes = context(destination, d) <> token

      case Encryption.encrypt_to_blob(bytes, key) do
        {:ok, blob} -> {:ok, %{destination | token_ciphertext: blob}}
        _ -> {:error, :core_unavailable}
      end
    else
      false -> {:error, :invalid_proof}
      _ -> {:error, :vault_sealed}
    end
  end

  def prepare(_, _, _), do: {:ok, nil}

  defp context(e, d) do
    {:operator_push, e.key_version, d.environment_id, d.issuer_sha256, d.id, e.revision, e.app_id,
     e.platform, e.environment, e.token_sha256}
    |> :erlang.term_to_binary([:deterministic])
    |> Proof.sha()
  end

  defp valid_token?("ios", value) when is_binary(value),
    do: Regex.match?(~r/\A(?:[a-f0-9]{2}){16,256}\z/, value)

  defp valid_token?("android", value) when is_binary(value),
    do: Regex.match?(~r/\A[!-~]{16,4096}\z/, value)

  defp valid_token?(_, _), do: false

  def apply!(%{epoch: epoch, intent: intent}, d, endpoint) do
    ensure!(Authorizations.snapshot() == epoch, :vault_sealed)
    result = persist!(intent.action, d.id, endpoint)
    d |> Changeset.change(push_generation: d.push_generation + 1) |> Repo.update!()
    result
  end

  defp persist!("push.unbind", id, nil) do
    forget(id)
    "unbound"
  end

  defp persist!("push.bind", id, %Endpoint{device_id: id} = endpoint) do
    changeset =
      endpoint
      |> Changeset.change()
      |> Changeset.unique_constraint(:token_sha256, name: :operator_push_destination)

    case Repo.insert(changeset,
           log: false,
           conflict_target: :device_id,
           on_conflict: {:replace_all_except, [:id, :inserted_at]}
         ) do
      {:ok, _} -> "bound"
      _ -> Repo.rollback(:conflict)
    end
  end

  def forget(device_id) do
    Repo.delete_all(from(e in Endpoint, where: e.device_id == ^device_id), log: false)
    :ok
  end

  @doc "Revalidate the exact destination immediately before contacting the provider."
  def deliver(%Endpoint{} = e, event_id, ready? \\ fn -> true end) do
    with %{providers: providers} = c <- config(),
         %{environment: env} = provider when env == e.environment <- providers[e.platform] do
      resolve = fn -> resolve_token(c, e, ready?) end
      result = Provider.send_notification(provider, resolve, event_id)
      if result == :invalid_token, do: disable(e)
      result
    else
      _ -> :paused
    end
  end

  defp resolve_token(c, e, ready?) do
    with ^c <- config(),
         true <- ready?.(),
         %Device{} = d <- current_device(c, e),
         {:ok, key} <- SealState.get_master_key() do
      case decrypt(e, d, key) do
        {:error, :corrupt} -> :permanent
        result -> result
      end
    else
      false -> :discarded
      :obsolete -> :permanent
      _ -> :paused
    end
  catch
    :exit, _ -> :paused
  end

  defp current_device(c, e) do
    now = DateTime.utc_now(:second)

    query =
      from(d in Device,
        join: p in Endpoint,
        on: p.device_id == d.id,
        where:
          d.id == ^e.device_id and d.state == "active" and d.not_before <= ^now and
            d.not_after > ^now and d.issuer_sha256 == ^c.issuer_sha256 and
            d.environment_id == ^c.environment_id and "push.self" in d.capabilities and
            "inbox.read" in d.capabilities and p.id == ^e.id and p.revision == ^e.revision and
            is_nil(p.disabled_at),
        select: d
      )

    Repo.one(query, log: false) || :obsolete
  end

  defp decrypt(%Endpoint{key_version: @version, app_id: @app} = e, d, key) do
    prefix = context(e, d)

    with {:ok, <<^prefix::binary-32, token::binary>>} <-
           Encryption.decrypt_from_blob(e.token_ciphertext, key),
         true <- Proof.hex(token) == e.token_sha256 do
      {:ok, token}
    else
      _ -> {:error, :corrupt}
    end
  end

  defp decrypt(_, _, _), do: {:error, :corrupt}

  defp disable(e) do
    query = from(p in Endpoint, where: p.id == ^e.id and p.revision == ^e.revision)

    Repo.update_all(
      query,
      [set: [disabled_at: DateTime.utc_now(:second), token_ciphertext: <<>>]],
      log: false
    )
  end

  defp ensure!(true, _), do: :ok
  defp ensure!(false, code), do: Repo.rollback(code)
end
