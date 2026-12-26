defmodule SecretHub.Core.Auth.CliAccess do
  @moduledoc """
  Operator-approved CLI login flow.

  The CLI creates a pending request and shows the short user code to the
  operator. An admin approves the request with an AppRole, and the CLI polling
  request receives a normal AppRole token once.
  """

  import Ecto.Query

  alias SecretHub.Core.{Audit, Repo}
  alias SecretHub.Core.Auth.{AppRole, CliGrant}
  alias SecretHub.Shared.Schemas.{CliAccessRequest, Role}

  @ttl_seconds 10 * 60
  @poll_interval_seconds 2
  @max_code_attempts 5
  @visible_statuses [:pending, :approved, :revoked]

  @doc """
  Returns the client polling interval in seconds.
  """
  @spec poll_interval_seconds() :: pos_integer()
  def poll_interval_seconds, do: @poll_interval_seconds

  @doc """
  Creates a pending CLI access request.
  """
  @spec create_request(map(), String.t()) :: {:ok, CliAccessRequest.t()} | {:error, term()}
  def create_request(metadata, source_ip) when is_map(metadata) do
    create_request(metadata, source_ip, @max_code_attempts)
  end

  @doc """
  Lists pending, unexpired CLI access requests for admin review.
  """
  @spec list_pending() :: [CliAccessRequest.t()]
  def list_pending do
    now = now()

    from(r in CliAccessRequest,
      where: r.status == :pending and r.expires_at > ^now,
      order_by: [asc: r.inserted_at]
    )
    |> Repo.all()
  end

  @doc """
  Lists CLI access requests that should remain visible to admins.

  Pending requests disappear after expiry, while approved and revoked requests
  stay in the table so admins can audit and revoke issued CLI access.
  """
  @spec list_visible() :: [CliAccessRequest.t()]
  def list_visible do
    now = now()

    from(r in CliAccessRequest,
      where: r.status in ^@visible_statuses and (r.status != :pending or r.expires_at > ^now),
      order_by: [desc: r.inserted_at]
    )
    |> Repo.all()
  end

  @doc """
  Approves a pending request and binds it to an AppRole.
  """
  @spec approve_request(String.t(), String.t(), String.t()) ::
          {:ok, CliAccessRequest.t()} | {:error, atom()}
  def approve_request(id, role_id, approved_by) do
    mutate(id, fn request ->
      with :ok <- ensure_pending(request),
           {:ok, role} <- get_approle(role_id) do
        approve(request, role, approved_by, nil)
      end
    end)
  end

  @doc false
  def approve_mobile(id, role_ref, actor) do
    mutate(id, fn request ->
      with :ok <- ensure_pending(request),
           {:ok, grant} <- CliGrant.by_ref(role_ref, true) do
        approve(request, grant.role, actor, grant.digest)
      end
    end)
  end

  defp approve(request, role, actor, digest) do
    with :ok <- ensure_not_expired(request) do
      request
      |> CliAccessRequest.changeset(%{
        status: :approved,
        role_id: role.role_id,
        approved_by: actor,
        approved_at: now()
      })
      |> Ecto.Changeset.put_change(:approval_digest, digest)
      |> Repo.update()
    end
  end

  @doc "Rejects an unexpired pending CLI request."
  @spec reject_request(String.t(), String.t()) :: {:ok, CliAccessRequest.t()} | {:error, atom()}
  def reject_request(id, rejected_by) do
    mutate(id, fn request ->
      with :ok <- ensure_pending(request),
           :ok <- ensure_not_expired(request) do
        request
        |> CliAccessRequest.changeset(%{
          status: :rejected,
          rejected_by: rejected_by,
          rejected_at: now()
        })
        |> Repo.update()
      end
    end)
  end

  @doc "Revokes a visible request and invalidates tokens issued from it."
  @spec revoke_request(String.t(), String.t()) :: {:ok, CliAccessRequest.t()} | {:error, term()}
  def revoke_request(id, revoked_by) do
    mutate(id, &revoke_locked(&1, revoked_by))
  end

  defp revoke_locked(request, revoked_by) do
    changes = %{status: :revoked, revoked_by: revoked_by, revoked_at: now()}

    with :ok <- ensure_revokeable(request),
         {:ok, revoked} <- Repo.update(CliAccessRequest.changeset(request, changes)) do
      case audit_revocation(revoked, revoked_by) do
        {:ok, _} -> {:ok, revoked}
        _ -> Repo.rollback(:audit_unavailable)
      end
    end
  end

  # All changes including Web actions and expiry-on-poll take this same row
  # lock before checking the current state and the clock.
  defp mutate(id, action) do
    case Ecto.UUID.cast(id) do
      {:ok, ^id} -> transact(fn -> mutate_locked(id, action) end)
      _ -> {:error, :not_found}
    end
  end

  defp mutate_locked(id, action) do
    case Repo.one(from(r in CliAccessRequest, where: r.id == ^id, lock: "FOR UPDATE")) do
      nil -> {:error, :not_found}
      request -> action.(request)
    end
  end

  defp transact(action) do
    case Repo.transaction(action) do
      {:ok, result} -> result
      {:error, reason} -> {:error, reason}
    end
  end

  @doc "Polls using the private claim identifier."
  @spec poll_request(String.t()) ::
          {:pending, CliAccessRequest.t()}
          | {:approved, map()}
          | {:error, atom()}
  def poll_request(request_id) do
    case Ecto.UUID.cast(request_id) do
      {:ok, ^request_id} ->
        transact(fn ->
          from(r in CliAccessRequest, where: r.request_id == ^request_id, lock: "FOR UPDATE")
          |> Repo.one(log: false)
          |> poll_locked()
        end)

      _ ->
        {:error, :not_found}
    end
  end

  defp poll_locked(nil), do: {:error, :not_found}
  defp poll_locked(%{status: :revoked}), do: {:error, :revoked}
  defp poll_locked(%{status: :consumed}), do: {:error, :already_consumed}
  defp poll_locked(%{consumed_at: t}) when not is_nil(t), do: {:error, :already_consumed}

  defp poll_locked(%{status: status} = request) when status in [:pending, :approved] do
    cond do
      expired?(request) ->
        expire_request(request)
        {:error, :expired}

      status == :pending ->
        {:pending, request}

      true ->
        issue_and_consume(request)
    end
  end

  defp poll_locked(request), do: {:error, request.status}

  defp create_request(_metadata, _source_ip, 0), do: {:error, :user_code_collision}

  defp create_request(metadata, source_ip, attempts_left) do
    attrs = %{
      request_id: Ecto.UUID.generate(),
      user_code: generate_user_code(),
      status: :pending,
      source_ip: source_ip,
      metadata: sanitize_metadata(metadata),
      expires_at: DateTime.add(now(), @ttl_seconds, :second)
    }

    %CliAccessRequest{}
    |> CliAccessRequest.changeset(attrs)
    |> Repo.insert(log: false)
    |> case do
      {:ok, request} ->
        {:ok, request}

      {:error, changeset} ->
        if unique_user_code_error?(changeset) do
          create_request(metadata, source_ip, attempts_left - 1)
        else
          {:error, changeset}
        end
    end
  end

  defp issue_and_consume(request) do
    with {:ok, metadata} <- token_metadata(request),
         :ok <- ensure_not_expired(request),
         {:ok, token_response} <-
           AppRole.issue_token_for_role(request.role_id, "cli_access", metadata),
         :ok <- ensure_not_expired(request),
         {:ok, _request} <- consume_request(request) do
      {:approved, token_response}
    else
      {:error, "Role not found"} -> {:error, :role_not_found}
      {:error, "Role disabled"} -> {:error, :role_disabled}
      {:error, :grant_changed} -> {:error, :grant_changed}
      {:error, :expired} -> Repo.rollback(:expired)
      {:error, _changeset} -> Repo.rollback(:consume_failed)
    end
  end

  defp token_metadata(%{approval_digest: nil} = request),
    do: {:ok, %{cli_access_request_id: request.id}}

  defp token_metadata(request) do
    with {:ok, grant} <- CliGrant.current(request) do
      {:ok, %{cli_access_request_id: request.id, cli_approval_digest: grant.digest}}
    end
  end

  defp consume_request(request) do
    request
    |> CliAccessRequest.changeset(%{consumed_at: now()})
    |> Repo.update()
  end

  defp expire_request(request) do
    request
    |> CliAccessRequest.changeset(%{status: :expired})
    |> Repo.update()
  end

  defp ensure_pending(%{status: :pending}), do: :ok
  defp ensure_pending(%{status: :approved}), do: {:error, :already_approved}
  defp ensure_pending(%{status: :consumed}), do: {:error, :already_consumed}
  defp ensure_pending(%{status: :rejected}), do: {:error, :rejected}
  defp ensure_pending(%{status: :expired}), do: {:error, :expired}
  defp ensure_pending(%{status: :revoked}), do: {:error, :revoked}

  defp ensure_revokeable(%{status: status}) when status in [:pending, :approved, :consumed],
    do: :ok

  defp ensure_revokeable(%{status: :revoked}), do: {:error, :already_revoked}
  defp ensure_revokeable(%{status: :rejected}), do: {:error, :rejected}
  defp ensure_revokeable(%{status: :expired}), do: {:error, :expired}

  defp ensure_not_expired(request) do
    if expired?(request), do: {:error, :expired}, else: :ok
  end

  defp expired?(%{expires_at: expires_at}) do
    DateTime.compare(expires_at, now()) != :gt
  end

  defp get_approle(role_id) do
    case Repo.one(
           from(r in Role,
             where: r.role_id == ^role_id and r.auth_type == "approle" and r.enabled,
             lock: "FOR SHARE"
           )
         ) do
      nil -> {:error, :role_not_found}
      role -> {:ok, role}
    end
  end

  defp generate_user_code do
    <<number::32>> = :crypto.strong_rand_bytes(4)

    number
    |> Integer.to_string(32)
    |> String.upcase()
    |> String.pad_leading(6, "0")
    |> String.slice(-6, 6)
    |> String.replace(~r/[0189]/, "A")
  end

  defp sanitize_metadata(metadata) do
    metadata
    |> Enum.reduce(%{}, fn {key, value}, acc ->
      key = to_string(key)

      if allowed_metadata_value?(value) do
        Map.put(acc, key, value)
      else
        acc
      end
    end)
  end

  defp allowed_metadata_value?(value) when is_binary(value), do: true
  defp allowed_metadata_value?(value) when is_boolean(value), do: true
  defp allowed_metadata_value?(value) when is_integer(value), do: true
  defp allowed_metadata_value?(_value), do: false

  defp unique_user_code_error?(changeset) do
    Keyword.has_key?(changeset.errors, :user_code)
  end

  defp audit_revocation(request, revoked_by) do
    Audit.log_event(%{
      event_type: "approle_token_revoked",
      actor_type: "admin",
      actor_id: revoked_by,
      event_data: %{
        cli_access_request_id: request.id,
        role_id: request.role_id,
        user_code: request.user_code
      },
      access_granted: true,
      response_time_ms: 0
    })
  end

  defp now, do: DateTime.utc_now() |> DateTime.truncate(:second)
end
