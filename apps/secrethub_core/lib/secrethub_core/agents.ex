defmodule SecretHub.Core.Agents do
  @moduledoc """
  Core service for agent management and lifecycle operations.

  This module provides the business logic for:
  - Agent bootstrap and authentication
  - WebSocket connection management
  - Policy-based access control for agents
  - Agent monitoring and health checks
  - Certificate issuance and revocation
  - Integration with audit logging
  """

  require Logger
  import Ecto.Query

  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Core.{Audit, AuthorizationVersions, HostCredentials, Repo}
  alias SecretHub.Core.PKI.IssuancePolicy
  alias SecretHub.Shared.Schemas.Agent
  alias SecretHub.Shared.Schemas.Application, as: App
  alias SecretHub.Shared.Schemas.{Certificate, Lease, Policy}

  @type result :: {:ok, term()} | {:error, term()}
  @runtime_connectable_statuses [
    :certificate_issued,
    :connect_info_delivered,
    :active,
    :trusted_connected,
    :disconnected
  ]
  @runtime_authorized_statuses [:active, :trusted_connected]
  @runtime_disconnectable_statuses [:active, :trusted_connected, :connect_info_delivered]

  @doc """
  Bootstrap a new agent using RoleID/SecretID authentication.
  """
  def bootstrap_agent(role_id, secret_id, metadata \\ %{}) do
    with :ok <- validate_bootstrap_credentials(role_id, secret_id) do
      agent_id = generate_agent_id(metadata)

      Repo.transact(fn ->
        AuthorizationVersions.lock_global()

        case Repo.get_by(Agent, agent_id: agent_id) do
          nil ->
            bootstrap_new_agent(agent_id, role_id, secret_id, metadata)

          %Agent{} = existing_agent ->
            bootstrap_existing_agent(existing_agent, agent_id)
        end
      end)
    end
  end

  @doc """
  Authenticate an agent using its client certificate.
  """
  def authenticate_agent(client_cert_pem) do
    with {:ok, cert} <- parse_certificate(client_cert_pem),
         {:ok, certificate} <- find_valid_certificate(cert),
         {:ok, agent} <- find_agent_for_certificate(certificate),
         :ok <- verify_agent_active(agent) do
      Agent.heartbeat_changeset(agent)
      |> Repo.update()

      {:ok, agent}
    end
  end

  @doc """
  Update agent heartbeat (called from WebSocket connection).
  """
  def update_heartbeat(agent_id) do
    case Repo.get_by(Agent, agent_id: agent_id) do
      %Agent{} = agent ->
        Agent.heartbeat_changeset(agent)
        |> Repo.update()

      nil ->
        {:error, "Agent not found"}
    end
  end

  @doc "Mark a legacy channel disconnected without overwriting a concurrent suspension or revocation."
  def mark_disconnected(agent_id) do
    mark_disconnected_if_current(from(a in Agent, where: a.agent_id == ^agent_id))

    case Repo.get_by(Agent, agent_id: agent_id) do
      nil -> {:error, "Agent not found"}
      agent -> {:ok, agent}
    end
  end

  @doc "Mark a runtime channel disconnected only if its certificate is still bound."
  def mark_disconnected(agent_id, certificate_id) when is_binary(certificate_id) do
    from(a in Agent,
      where: a.agent_id == ^agent_id and a.certificate_id == ^certificate_id
    )
    |> mark_disconnected_if_current()
  end

  defp mark_disconnected_if_current(query) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    query
    |> where([a], a.status in ^@runtime_disconnectable_statuses)
    |> Repo.update_all(set: [status: :disconnected, last_seen_at: now, updated_at: now])

    :ok
  end

  @doc """
  Request disconnection of the current local runtime channel. The signed event
  records intent. Only channel termination updates the persisted connection
  state. This does not suspend the Agent or prevent automatic reconnection.
  """
  def request_disconnect(agent_id) when is_binary(agent_id) do
    with %Agent{} = agent <- Repo.get_by(Agent, agent_id: agent_id),
         {:ok, connection} <- ConnectionManager.get_connection(agent_id),
         :ok <- audit_lifecycle(agent, :disconnect_requested) do
      ConnectionManager.request_disconnect(agent_id, connection.socket_pid)
    else
      nil -> {:error, :not_found}
      {:error, _} = error -> error
    end
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> {:error, :unavailable}
  catch
    :exit, _ -> {:error, :unavailable}
  end

  @doc """
  Mark agent as connected through the trusted mTLS runtime endpoint.
  """
  def mark_trusted_connected(agent_id), do: mark_trusted_connected(agent_id, nil)

  def mark_trusted_connected(agent_id, certificate_id) do
    with {:ok, certificate_id} <- cast_certificate_id(certificate_id),
         :ok <-
           runtime_authorization_error(agent_id, certificate_id, @runtime_connectable_statuses) do
      do_mark_trusted_connected(agent_id, certificate_id)
    end
  end

  defp do_mark_trusted_connected(agent_id, certificate_id) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    query = trusted_connectable_query(agent_id, certificate_id, now)

    case Repo.update_all(query,
           set: [
             status: :trusted_connected,
             authenticated_at: now,
             last_seen_at: now,
             last_heartbeat_at: now
           ]
         ) do
      {1, _} ->
        {:ok, Repo.get_by!(Agent, agent_id: agent_id)}

      {0, _} ->
        runtime_authorization_error(agent_id, certificate_id, @runtime_connectable_statuses)
    end
  end

  defp trusted_connectable_query(agent_id, certificate_id, now) do
    from(a in Agent,
      join: c in Certificate,
      on: c.id == a.certificate_id,
      where:
        a.agent_id == ^agent_id and
          a.certificate_id == ^certificate_id and
          a.status in ^@runtime_connectable_statuses and
          c.id == ^certificate_id and
          c.cert_type == ^:agent_client and
          c.entity_id == ^agent_id and
          c.revoked == false and
          c.valid_until > ^now
    )
  end

  @doc """
  Authorize an already-joined trusted runtime request against current Core state.
  """
  def authorize_runtime(agent_id, certificate_id) do
    with {:ok, _, _} <- authorized_runtime_identity(agent_id, certificate_id), do: :ok
  end

  @doc false
  def authorized_runtime_identity(agent_id, certificate_id) do
    with {:ok, certificate_id} <- cast_certificate_id(certificate_id),
         {:ok, agent, certificate} <- runtime_agent_and_certificate(agent_id, certificate_id),
         :ok <- verify_runtime_agent_status(agent, @runtime_authorized_statuses),
         :ok <- verify_runtime_certificate_binding(agent, certificate),
         :ok <- verify_runtime_certificate(certificate, agent_id) do
      {:ok, agent, certificate}
    end
  end

  @doc """
  Whether an enrolled Agent is still a trusted source for its device-held keys.

  Unlike `authorize_runtime/2` this does not require a live connection: a
  disconnected Agent stays trusted, while suspended, revoked or otherwise
  non-connectable Agents and revoked, expired or mismatched certificates do not.
  """
  def trusted_identity_source?(agent_id, certificate_id) do
    with {:ok, certificate_id} <- cast_certificate_id(certificate_id),
         :ok <-
           runtime_authorization_error(agent_id, certificate_id, @runtime_connectable_statuses) do
      true
    else
      _ -> false
    end
  end

  @doc """
  Suspend an agent (temporary disable).
  """
  def suspend_agent(agent_id, reason \\ nil),
    do: disable_agent([agent_id: agent_id], :suspended, reason)

  @doc """
  Revoke an agent (permanent disable).
  """
  def revoke_agent(agent_id, reason \\ nil),
    do: disable_agent([agent_id: agent_id], :revoked, reason)

  @doc """
  Delete an agent registration.

  Remove applications and unbind policies first. Expire leases, revoke the
  certificate, erase owned credentials and record the event atomically.
  Historical audit and lease rows keep the public Agent ID for traceability.
  """
  def delete_agent(agent_id) do
    result =
      Repo.transact(fn ->
        AuthorizationVersions.lock_global()

        case Repo.get_by(Agent, agent_id: agent_id) do
          nil -> {:error, "Agent not found"}
          agent -> delete_agent_locked(agent)
        end
      end)

    with {:ok, deleted} <- result do
      disconnect_if_running(agent_id, "removed")
      {:ok, deleted}
    end
  end

  defp delete_agent_locked(agent) do
    if Repo.exists?(from(a in App, where: a.agent_id == ^agent.id)) or
         AuthorizationVersions.policy_bound?(agent) do
      {:error, :agent_in_use}
    else
      delete_unbound_agent(agent)
    end
  end

  defp delete_unbound_agent(agent) do
    HostCredentials.erase_owned_for_deletion!(agent)
    cancel_agent_leases(agent.agent_id)

    with :ok <- revoke_agent_certificate_locked(agent.certificate_id, :deleted),
         {:ok, deleted} <- Repo.delete(agent),
         :ok <- audit_lifecycle(agent, :deleted) do
      {:ok, deleted}
    end
  end

  @doc """
  List all agents with optional filtering.
  """
  def list_agents(filters \\ %{}) do
    query = from(a in Agent, preload: [:certificate, :policies])

    query =
      Enum.reduce(filters, query, fn
        {:status, status}, q ->
          where(q, [a], a.status == ^status)

        {:policy_id, policy_id}, q ->
          q
          |> join(:inner, [a], p in assoc(a, :policies))
          |> where([a, p], p.id == ^policy_id)

        {:search, search_term}, q ->
          search_term = "%#{search_term}%"
          where(q, [a], ilike(a.name, ^search_term) or ilike(a.agent_id, ^search_term))

        _, q ->
          q
      end)

    Repo.all(query)
  end

  @doc """
  Get agent by ID with preloaded relationships.
  """
  def get_agent(agent_id) do
    Repo.get_by(Agent, agent_id: agent_id)
    |> Repo.preload([:certificate, :policies])
  end

  @doc """
  Update agent configuration.
  """
  def update_agent_config(agent_id, config) do
    case Repo.get_by(Agent, agent_id: agent_id) do
      %Agent{} = agent ->
        agent
        |> Ecto.Changeset.change(%{config: config})
        |> Repo.update()

      nil ->
        {:error, "Agent not found"}
    end
  end

  @doc """
  Assign policies to an agent.
  """
  def assign_policies(agent_id, policy_ids) when is_list(policy_ids) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()
      agent = Repo.get_by(Agent, agent_id: agent_id) || Repo.rollback("Agent not found")
      selected = Repo.all(from(p in Policy, where: p.id in ^policy_ids))
      subject = "agent:" <> agent.id
      current = SecretHub.Core.Policies.get_entity_policies(subject)

      Enum.each(current, fn policy ->
        if policy.id not in policy_ids,
          do: SecretHub.Core.Policies.unbind_policy_from_entity(policy.id, subject)
      end)

      Enum.each(selected, fn policy ->
        case SecretHub.Core.Policies.bind_policy_to_entity(policy.id, subject) do
          {:ok, _} -> :ok
          {:error, reason} -> Repo.rollback(reason)
        end
      end)

      agent
      |> Repo.preload(:policies)
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.put_assoc(:policies, selected)
      |> Repo.update!()
    end)
  end

  @doc """
  Check if agent has access to a specific secret.
  """
  def check_secret_access(agent_id, secret) do
    with {:ok, agent} <- fetch_active_agent(agent_id) do
      case evaluate_agent_policies(agent, secret) do
        :ok ->
          audit_agent_action(agent_id, "secret_access_granted", true, %{
            secret_path: secret.secret_path
          })

          :ok

        {:error, reason} ->
          audit_agent_action(agent_id, "secret_access_denied", false, %{
            secret_path: secret.secret_path,
            reason: reason
          })

          {:error, reason}
      end
    end
  end

  @doc """
  Get agent statistics for monitoring.
  """
  def get_agent_stats do
    query =
      from(a in Agent,
        select: %{
          total: count(a.id),
          active: count(fragment("CASE WHEN ? = 'active' THEN 1 END", a.status)),
          disconnected: count(fragment("CASE WHEN ? = 'disconnected' THEN 1 END", a.status)),
          pending_bootstrap:
            count(fragment("CASE WHEN ? = 'pending_bootstrap' THEN 1 END", a.status)),
          suspended: count(fragment("CASE WHEN ? = 'suspended' THEN 1 END", a.status)),
          revoked: count(fragment("CASE WHEN ? = 'revoked' THEN 1 END", a.status))
        }
      )

    Repo.one(query)
  end

  @doc """
  Cleanup stale agents (no heartbeat for extended period).
  """
  def cleanup_stale_agents(timeout_hours \\ 24) do
    cutoff =
      DateTime.add(
        DateTime.utc_now() |> DateTime.truncate(:second),
        -timeout_hours * 3600,
        :second
      )

    from(a in Agent,
      where: a.last_heartbeat_at < ^cutoff and a.status in [:active, :disconnected]
    )
    |> Repo.update_all(set: [status: :disconnected])
  end

  @doc """
  Register a new agent with the given attributes.

  Creates the agent in `:pending_bootstrap` status. Policies are assigned
  via the join table if `policy_ids` are provided.

  ## Parameters

  - `attrs` - Map with:
    - `:agent_id` - Unique agent identifier (required)
    - `:name` - Human-readable name (required)
    - `:description` - Optional description
    - `:policy_ids` - List of policy UUIDs to assign
    - `:auth_method` - Authentication method (e.g., "approle")
    - `:metadata` - Additional metadata map
  """
  def register_agent(attrs) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()

      case register_agent_locked(attrs) do
        {:ok, agent} -> agent
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp register_agent_locked(attrs) do
    agent_attrs = %{
      agent_id: attrs[:agent_id],
      name: attrs[:name],
      description: attrs[:description],
      metadata:
        Map.merge(attrs[:metadata] || %{}, %{
          "auth_method" => attrs[:auth_method] || "approle"
        })
    }

    changeset = Agent.registration_changeset(%Agent{}, agent_attrs)

    case Repo.insert(changeset) do
      {:ok, agent} ->
        # Assign policies if provided
        if policy_ids = attrs[:policy_ids] do
          assign_policies(agent.agent_id, policy_ids)
        else
          {:ok, Repo.preload(agent, [:policies, :certificate])}
        end

      {:error, changeset} ->
        {:error, changeset}
    end
  end

  @doc """
  Generate AppRole credentials (role_id/secret_id) for a registered agent.

  Returns `{:ok, role_id, secret_id}` on success.
  """
  def generate_approle_credentials(agent_db_id) do
    case Repo.get(Agent, agent_db_id) do
      nil ->
        {:error, "Agent not found"}

      agent ->
        role_id = Ecto.UUID.generate()
        secret_id = Ecto.UUID.generate()

        agent
        |> Ecto.Changeset.change(%{role_id: role_id, secret_id: hash_secret_id(secret_id)})
        |> Repo.update()
        |> case do
          {:ok, _updated} -> {:ok, role_id, secret_id}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  @doc """
  Revoke an agent's certificate by database ID.

  Sets agent status to `:revoked` and revokes any associated certificate.
  """
  def revoke_agent_certificate(agent_db_id, reason \\ nil),
    do: disable_agent([id: agent_db_id], :revoked, reason)

  @doc """
  Get an agent by database ID (bang version). Preloads certificate and policies.

  Raises Ecto.NoResultsError if not found.
  """
  def get_agent!(agent_db_id) do
    Repo.get!(Agent, agent_db_id)
    |> Repo.preload([:certificate, :policies])
  end

  @doc """
  Authenticate an agent using AppRole credentials (role_id/secret_id).

  Validates the credentials, issues a certificate, and activates the agent.
  Returns the updated agent and certificate. Token generation is left to the web layer.
  """
  def authenticate_with_approle(role_id, secret_id) do
    case Repo.get_by(Agent, role_id: role_id) do
      nil ->
        {:error, "Invalid credentials"}

      %Agent{} = agent ->
        cond do
          not is_valid_agent_secret_id?(agent, secret_id) ->
            {:error, "Invalid credentials"}

          agent.status == :revoked ->
            {:error, "Agent has been revoked"}

          agent.status != :pending_bootstrap ->
            {:error, "Invalid credentials"}

          true ->
            authenticate_agent_with_valid_approle(agent)
        end
    end
  end

  # Private helper functions

  defp authenticate_agent_with_valid_approle(agent) do
    Repo.transact(fn ->
      AuthorizationVersions.lock_global()

      # A concurrent login may have consumed this bootstrap grant already.
      with %Agent{status: :pending_bootstrap, role_id: role, secret_id: secret} = current
           when role == agent.role_id and secret == agent.secret_id <- Repo.get(Agent, agent.id),
           {:ok, certificate} <- issue_agent_certificate(current),
           {:ok, updated} <-
             current
             |> Agent.authenticate_changeset(certificate)
             |> Ecto.Changeset.change(%{role_id: nil, secret_id: nil})
             |> Repo.update() do
        {:ok, %{certificate: certificate, agent: updated}}
      else
        {:error, _} -> {:error, "Failed to issue certificate"}
        _ -> {:error, "Invalid credentials"}
      end
    end)
  end

  defp is_valid_agent_secret_id?(%Agent{secret_id: stored_secret_id}, secret_id)
       when is_binary(secret_id) and is_binary(stored_secret_id) do
    cond do
      String.starts_with?(stored_secret_id, "sha256:") ->
        secure_compare(hash_secret_id(secret_id), stored_secret_id)

      true ->
        secure_compare(secret_id, stored_secret_id)
    end
  end

  defp is_valid_agent_secret_id?(_agent, _secret_id), do: false

  defp hash_secret_id(secret_id) when is_binary(secret_id) do
    "sha256:" <> (:crypto.hash(:sha256, secret_id) |> Base.encode16(case: :lower))
  end

  defp secure_compare(left, right)
       when is_binary(left) and is_binary(right) and byte_size(left) == byte_size(right) do
    Plug.Crypto.secure_compare(left, right)
  end

  defp secure_compare(_, _), do: false

  defp bootstrap_new_agent(agent_id, role_id, secret_id, metadata) do
    agent_attrs = %{
      agent_id: agent_id,
      name: Map.get(metadata, "name", agent_id),
      description: Map.get(metadata, "description", ""),
      role_id: role_id,
      secret_id: secret_id,
      ip_address: Map.get(metadata, "ip_address"),
      hostname: Map.get(metadata, "hostname"),
      user_agent: Map.get(metadata, "user_agent"),
      metadata: metadata
    }

    agent_changeset = Agent.bootstrap_changeset(%Agent{}, agent_attrs)

    case Repo.insert(agent_changeset) do
      {:ok, agent} ->
        issue_and_authenticate(agent, agent_id, "issue")

      {:error, changeset_error} ->
        {:error, "Failed to create agent: #{inspect(changeset_error)}"}
    end
  end

  defp bootstrap_existing_agent(existing_agent, agent_id) do
    if should_reissue_certificate?(existing_agent) do
      issue_and_authenticate(existing_agent, agent_id, "re-issue")
    else
      {:ok, existing_agent}
    end
  end

  defp issue_and_authenticate(agent, agent_id, action) do
    case issue_agent_certificate(agent) do
      {:ok, certificate} ->
        Agent.authenticate_changeset(agent, certificate)
        |> Repo.update()

      {:error, cert_error} ->
        Logger.error(
          "Failed to #{action} certificate for agent #{agent_id}: #{inspect(cert_error)}"
        )

        {:error, "Failed to #{action} certificate"}
    end
  end

  defp parse_certificate(client_cert_pem) do
    case Certificate.from_pem(client_cert_pem) do
      {:ok, _cert} = result -> result
      {:error, cert_error} -> {:error, "Invalid certificate: #{inspect(cert_error)}"}
    end
  end

  defp find_valid_certificate(cert) do
    fingerprint = Certificate.fingerprint(cert)

    case Repo.get_by(Certificate, fingerprint: fingerprint, revoked: false) do
      %Certificate{} = certificate -> {:ok, certificate}
      nil -> {:error, "Certificate not found or revoked"}
    end
  end

  defp find_agent_for_certificate(certificate) do
    case Repo.get_by(Agent, certificate_id: certificate.id) do
      %Agent{} = agent -> {:ok, agent}
      nil -> {:error, "No agent found for certificate"}
    end
  end

  defp verify_agent_active(agent) do
    if Agent.active?(agent), do: :ok, else: {:error, "Agent is not active"}
  end

  defp cast_certificate_id(certificate_id) when is_binary(certificate_id) do
    case Ecto.UUID.cast(certificate_id) do
      {:ok, uuid} -> {:ok, uuid}
      :error -> {:error, :invalid_certificate_id}
    end
  end

  defp cast_certificate_id(nil), do: {:error, :missing_certificate_id}
  defp cast_certificate_id(_certificate_id), do: {:error, :invalid_certificate_id}

  defp runtime_authorization_error(agent_id, certificate_id, allowed_statuses) do
    with {:ok, agent, certificate} <- runtime_agent_and_certificate(agent_id, certificate_id),
         :ok <- verify_runtime_agent_status(agent, allowed_statuses),
         :ok <- verify_runtime_certificate_binding(agent, certificate) do
      verify_runtime_certificate(certificate, agent_id)
    end
  end

  defp runtime_agent_and_certificate(agent_id, certificate_id) do
    # Resolve both records in one snapshot. Join on the presented ID so a
    # different existing certificate still reaches the binding check below.
    query =
      from(a in Agent,
        left_join: c in Certificate,
        on: c.id == ^certificate_id,
        where: a.agent_id == ^agent_id,
        select: {a, c}
      )

    case Repo.one(query) do
      nil -> {:error, :agent_not_found}
      {_agent, nil} -> {:error, :certificate_not_found}
      {%Agent{} = agent, %Certificate{} = certificate} -> {:ok, agent, certificate}
    end
  end

  defp verify_runtime_agent_status(%Agent{status: status}, allowed_statuses) do
    if status in allowed_statuses do
      :ok
    else
      {:error, :agent_not_active}
    end
  end

  defp verify_runtime_certificate_binding(agent, certificate) do
    cond do
      agent.certificate_id != certificate.id -> {:error, :certificate_mismatch}
      certificate.entity_id != agent.agent_id -> {:error, :certificate_entity_mismatch}
      true -> :ok
    end
  end

  defp verify_runtime_certificate(%Certificate{revoked: true}, _agent_id),
    do: {:error, :certificate_revoked}

  defp verify_runtime_certificate(%Certificate{cert_type: cert_type}, _agent_id)
       when cert_type != :agent_client,
       do: {:error, :invalid_certificate_type}

  defp verify_runtime_certificate(%Certificate{} = certificate, _agent_id) do
    cond do
      DateTime.compare(DateTime.utc_now(), certificate.valid_until) == :gt ->
        {:error, :certificate_expired}

      not IssuancePolicy.trusted_leaf?(certificate) ->
        {:error, :certificate_revoked}

      true ->
        :ok
    end
  end

  defp fetch_active_agent(agent_id) do
    case get_agent(agent_id) do
      %Agent{} = agent ->
        if Agent.active?(agent), do: {:ok, agent}, else: {:error, "Agent is not active"}

      nil ->
        {:error, "Agent not found"}
    end
  end

  # Serialize with enrollment and renewal. Only notify the runtime after the
  # status, current leaf, lease expiry and signed evidence have committed.
  defp disable_agent(selector, status, reason) do
    result =
      Repo.transact(fn ->
        AuthorizationVersions.lock_global()

        case Repo.get_by(Agent, selector) do
          nil -> {:error, "Agent not found"}
          agent -> disable_locked(agent, status, reason)
        end
      end)

    with {:ok, agent} <- result do
      disconnect_if_running(agent.agent_id, Atom.to_string(status))
      Logger.info("Agent #{agent.agent_id} #{status}")
      {:ok, agent}
    end
  end

  defp disable_locked(%Agent{status: :revoked}, :suspended, _reason), do: {:error, :revoked}

  defp disable_locked(agent, status, reason) do
    changeset =
      case status do
        same when same == agent.status -> Ecto.Changeset.change(agent)
        :suspended -> Agent.suspend_changeset(agent, reason)
        :revoked -> Agent.revoke_changeset(agent, reason)
      end

    with {:ok, updated} <- Repo.update(changeset),
         :ok <- revoke_agent_certificate_locked(updated.certificate_id, status) do
      cancel_agent_leases(updated.agent_id)

      with :ok <- audit_lifecycle(updated, status), do: {:ok, updated}
    end
  end

  defp audit_lifecycle(agent, action) do
    Audit.log_event(%{
      event_type: "auth.agent_#{action}",
      hash_version: 2,
      actor_type: "system",
      actor_id: "secrethub_core",
      agent_id: agent.agent_id,
      access_granted: if(action == :disconnect_requested, do: nil, else: false),
      event_data: %{"agent_id" => agent.agent_id, "certificate_id" => agent.certificate_id}
    })
    |> case do
      {:ok, _} -> :ok
      {:error, _} -> {:error, :audit_unavailable}
    end
  end

  defp revoke_agent_certificate_locked(nil, _status), do: :ok

  defp revoke_agent_certificate_locked(certificate_id, status) do
    with %Certificate{revoked: false} = certificate <- Repo.get(Certificate, certificate_id),
         {:ok, _} <- Repo.update(Certificate.revoke_changeset(certificate, "Agent #{status}")) do
      :ok
    else
      %Certificate{revoked: true} -> :ok
      nil -> {:error, :certificate_not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  defp disconnect_if_running(agent_id, reason) do
    if Process.whereis(ConnectionManager) do
      ConnectionManager.disconnect_agent(agent_id, reason)
    else
      :ok
    end
  catch
    # The transaction is already durable. A registry restart must not report
    # the committed state as a failed mutation. Runtime access rechecks it.
    :exit, _ ->
      Logger.warning("Agent channel notification unavailable", agent_id: agent_id)
      :ok
  end

  defp validate_bootstrap_credentials(role_id, secret_id) do
    # TODO: Implement actual RoleID/SecretID validation
    # For now, accept any valid UUID format
    with true <- valid_uuid?(role_id),
         true <- valid_uuid?(secret_id) do
      :ok
    else
      _ -> {:error, "Invalid RoleID or SecretID format"}
    end
  end

  defp valid_uuid?(string) do
    case Regex.run(~r/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i, string) do
      [_match] -> true
      _ -> false
    end
  end

  defp generate_agent_id(metadata) do
    hostname = Map.get(metadata, "hostname", "unknown")
    sanitized_hostname = String.replace(hostname, "[^a-zA-Z0-9\-]", "-")
    timestamp = :erlang.system_time(:millisecond)
    "#{sanitized_hostname}-#{timestamp}"
  end

  defp issue_agent_certificate(agent) do
    alias SecretHub.Core.PKI.CA
    CA.issue_agent_certificate(agent.agent_id)
  end

  defp should_reissue_certificate?(agent) do
    if agent.certificate_id do
      certificate = Repo.get(Certificate, agent.certificate_id)
      certificate && should_reissue_cert?(certificate)
    else
      true
    end
  end

  defp should_reissue_cert?(certificate) do
    # Reissue if certificate expires within 7 days or is revoked
    expires_soon? =
      DateTime.compare(
        certificate.valid_until,
        DateTime.add(DateTime.utc_now() |> DateTime.truncate(:second), 7 * 24 * 3600, :second)
      ) != :gt

    revoked? = certificate.revoked
    expires_soon? or revoked?
  end

  defp cancel_agent_leases(agent_id) do
    from(l in Lease,
      where:
        l.agent_id == ^agent_id and
          l.expires_at > ^(DateTime.utc_now() |> DateTime.truncate(:second))
    )
    |> Repo.update_all(set: [expires_at: DateTime.utc_now() |> DateTime.truncate(:second)])
  end

  defp evaluate_agent_policies(agent, secret) do
    # Check if agent has any policies that allow access to this secret
    agent_policies = agent.policies || []

    case Enum.find(agent_policies, fn policy ->
           # TODO: Implement actual policy evaluation logic
           # For now, check if secret path matches policy patterns
           secret_matches_policy?(secret, policy)
         end) do
      nil -> {:error, "No policy allows access to this secret"}
      _policy -> :ok
    end
  end

  defp secret_matches_policy?(secret, policy) do
    # TODO: Implement sophisticated policy matching
    # For now, simple path prefix matching
    policy_paths = Map.get(policy.metadata, "allowed_paths", [])

    Enum.any?(policy_paths, fn path ->
      String.starts_with?(secret.secret_path, path)
    end)
  end

  defp audit_agent_action(agent_id, action, success, event_data) do
    Audit.log_event(%{
      agent_id: agent_id,
      event_type: action,
      actor_type: "agent",
      actor_id: agent_id,
      access_granted: success,
      response_time_ms: 0,
      event_data: event_data
    })

    status = if success, do: "SUCCESS", else: "FAILED"
    Logger.info("Agent #{agent_id} #{action}: #{status}")
  end
end
