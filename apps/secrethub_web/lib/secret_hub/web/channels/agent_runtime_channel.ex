defmodule SecretHub.Web.AgentRuntimeChannel do
  @moduledoc """
  Trusted Agent runtime protocol channel.
  """

  use Phoenix.Channel, log_handle_in: false, log_join: false
  import Ecto.Query
  require Logger

  alias SecretHub.Core.AccessAudit
  alias SecretHub.Core.AccessAudit.IngestionGate
  alias SecretHub.Core.Agents
  alias SecretHub.Core.Agents.CertificateRenewal
  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Core.AgentSecretWrites
  alias SecretHub.Core.AuthorizationVersions
  alias SecretHub.Core.CredentialTimings
  alias SecretHub.Core.HostCredentials
  alias SecretHub.Core.KubernetesBindings
  alias SecretHub.Core.PKI.ClientAuth.Notifier
  alias SecretHub.Core.Repo
  alias SecretHub.Core.RuntimeAuthorization
  alias SecretHub.Core.RuntimePrincipal
  alias SecretHub.Core.Secrets
  alias SecretHub.Core.UpgradeGates
  alias SecretHub.Shared.AccessAudit.{Event, Telemetry}
  alias SecretHub.Shared.Kubernetes.WorkloadRequest
  alias SecretHub.Shared.LaunchProfile
  alias SecretHub.Shared.Schemas.AuthorizationEpoch

  @workload_capability WorkloadRequest.capability()

  @impl true
  def join("agent:runtime", payload, socket) when is_map(payload) do
    with {:ok, agent_id} <- fetch_assign(socket, :agent_id),
         {:ok, cert_serial} <- fetch_assign(socket, :certificate_serial),
         {:ok, cert_fingerprint} <- fetch_assign(socket, :certificate_fingerprint),
         {:ok, cert_id} <- fetch_assign(socket, :certificate_id) do
      metadata = %{
        certificate_id: cert_id,
        certificate_fingerprint: cert_fingerprint,
        certificate_serial: cert_serial,
        peer: socket.assigns[:peer]
      }

      capabilities = Map.get(payload, "runtime_capabilities", [])

      with :ok <- subscribe_runtime_topics(),
           {:ok, minimum_uds_auth_version} <-
             admit_connection(agent_id, metadata, capabilities) do
        finish_join(socket, metadata, agent_id, capabilities, minimum_uds_auth_version)
      else
        {:error, reason} -> {:error, join_error(reason)}
      end
    else
      {:error, :missing_assign} -> {:error, %{reason: "mtls_required"}}
    end
  rescue
    _ -> {:error, %{reason: "UNAVAILABLE"}}
  end

  def join(_topic, _payload, _socket), do: {:error, %{reason: "unknown_topic"}}

  defp subscribe_runtime_topics do
    :ok = Notifier.subscribe()
    :ok = Phoenix.PubSub.subscribe(SecretHub.Web.PubSub, "authorization:uds_auth_floor")
    Phoenix.PubSub.subscribe(SecretHub.Web.PubSub, "ssh:policy")
  end

  defp finish_join(socket, metadata, agent_id, capabilities, minimum_uds_auth_version) do
    capabilities =
      capabilities
      |> Enum.filter(
        &(&1 in [
            "uds_auth_v2",
            "ssh_lookup_v1",
            "ssh_signing_v1",
            "access_audit_v1",
            "local_socket_read_v1",
            "host_credentials_v1",
            "secret_write_v1",
            @workload_capability,
            "agent_certificate_renewal_v1"
          ])
      )
      |> Enum.uniq()
      |> filter_workload_capability()
      |> Enum.sort()

    socket = assign(socket, :runtime_capabilities, capabilities)

    {:ok,
     %{
       status: "accepted",
       minimum_uds_auth_version: minimum_uds_auth_version,
       runtime_capabilities: capabilities,
       agent_id: agent_id,
       certificate_serial: metadata.certificate_serial,
       certificate_fingerprint: metadata.certificate_fingerprint,
       certificate_id: metadata.certificate_id
     }, socket}
  end

  defp filter_workload_capability(capabilities) do
    if @workload_capability in capabilities and
         ("access_audit_v1" not in capabilities or not KubernetesBindings.ready?() or
            not AccessAudit.workload_schema_ready?()) do
      List.delete(capabilities, @workload_capability)
    else
      capabilities
    end
  end

  defp join_error(reason) when reason in [:incompatible_version, :invalid_capabilities],
    do: %{reason: "INCOMPATIBLE_VERSION"}

  defp join_error(reason), do: runtime_unauthorized_payload(reason)

  @impl true
  def handle_in("agent:hello", payload, socket) do
    with_runtime_authorized(socket, fn ->
      agent_id = socket.assigns.agent_id
      Agents.update_agent_config(agent_id, %{"runtime_info" => payload})
      {:reply, {:ok, %{event: "agent:accepted"}}, socket}
    end)
  end

  def handle_in("agent:heartbeat", _payload, socket) do
    with_runtime_authorized(socket, fn ->
      agent_id = socket.assigns.agent_id
      :ok = ConnectionManager.heartbeat(agent_id)
      Agents.update_heartbeat(agent_id)

      {:reply,
       {:ok, %{status: "alive", timestamp: DateTime.utc_now() |> DateTime.truncate(:second)}},
       socket}
    end)
  end

  def handle_in("agent:certificate:renew", payload, socket) do
    with_runtime_authorized(socket, fn ->
      with true <- "agent_certificate_renewal_v1" in socket.assigns.runtime_capabilities,
           %{"csr_pem" => csr_pem} when map_size(payload) == 1 <- payload,
           {:ok, certificate} <-
             CertificateRenewal.issue(
               socket.assigns.agent_id,
               socket.assigns.certificate_id,
               csr_pem
             ) do
        {:reply,
         {:ok,
          %{
            certificate_pem: certificate.certificate_pem,
            certificate_id: certificate.id,
            certificate_fingerprint: certificate.fingerprint,
            certificate_serial: certificate.serial_number,
            valid_until: certificate.valid_until
          }}, socket}
      else
        false -> {:reply, {:error, %{reason: "renewal_unavailable"}}, socket}
        {:error, reason} -> {:reply, {:error, %{reason: renewal_error(reason)}}, socket}
        _ -> {:reply, {:error, %{reason: "invalid_request"}}, socket}
      end
    end)
  rescue
    exception ->
      Logger.warning("Agent certificate renewal failed", reason: exception.__struct__)
      {:reply, {:error, %{reason: "renewal_unavailable"}}, socket}
  end

  def handle_in("audit:batch", payload, socket) do
    result =
      IngestionGate.run(fn ->
        with_runtime_authorized(socket, fn -> authorized_audit_batch(socket, payload) end)
      end)

    case result do
      :busy -> audit_failure(socket, :audit_busy)
      response -> response
    end
  rescue
    error ->
      # Exception messages can contain request data; expose only the bounded
      # operational failure and the exception type to the server log.
      Logger.error("Access audit ingestion failed (#{inspect(error.__struct__)})")
      {:reply, {:error, %{reason: "audit_unavailable"}}, socket}
  end

  def handle_in("secret:read_workload", payload, socket) do
    if workload_capable?(socket) do
      identity = Map.take(socket.assigns, [:agent_id, :certificate_id])

      case RuntimeAuthorization.authorize_workload_static_read(identity, payload) do
        {:ok, values} -> {:reply, {:ok, values}, socket}
        {:error, reason} -> {:reply, {:error, %{reason: Event.reason(reason, 3)}}, socket}
      end
    else
      {:reply, {:error, %{reason: "capability_unavailable"}}, socket}
    end
  rescue
    _ -> {:reply, {:error, %{reason: "internal_error"}}, socket}
  end

  def handle_in("secret:read_local", payload, socket) do
    with_runtime_authorized(socket, fn ->
      allowed = ~w(path known_revision audit_request_id audit_attempt_id)

      cond do
        "local_socket_read_v1" not in (socket.assigns[:runtime_capabilities] || []) ->
          rejected_read_reply(socket, nil, audit_correlation(payload), :incompatible_version)

        not is_map(payload) or Enum.any?(Map.keys(payload), &(&1 not in allowed)) ->
          rejected_read_reply(socket, nil, audit_correlation(payload), :invalid_request)

        not is_binary(payload["path"]) or payload["path"] == "" ->
          rejected_read_reply(socket, nil, audit_correlation(payload), :invalid_request)

        true ->
          local_read_reply(socket, payload)
      end
    end)
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  # Agent-scoped host credentials. Identity comes only from the mTLS socket;
  # caller-supplied Agent or application identity is not part of the payload.
  def handle_in("credential:" <> operation, payload, socket)
      when operation in ~w(get put delete list) do
    handler = fn ->
      with_runtime_authorized(socket, fn ->
        dispatch_credential(socket, operation, payload)
      end)
    end

    if operation == "get", do: run_credential_read(handler, socket), else: handler.()
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  # Agent-scoped static secret publication from the Agent's local socket.
  def handle_in("secret:" <> operation, payload, socket) when operation in ~w(write delete) do
    with_runtime_authorized(socket, fn ->
      cond do
        "secret_write_v1" not in (socket.assigns[:runtime_capabilities] || []) ->
          {:reply, {:error, %{reason: "INCOMPATIBLE_VERSION"}}, socket}

        not is_map(payload) ->
          {:reply, {:error, credential_failure(:invalid_request)}, socket}

        true ->
          secret_write_reply(socket, operation, payload)
      end
    end)
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  def handle_in("secret:read", %{"path" => secret_path} = payload, socket)
      when is_binary(secret_path) and secret_path != "" do
    with_runtime_authorized(socket, fn ->
      static_read_reply(socket, secret_path, payload)
    end)
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  def handle_in("secret:read", payload, socket) do
    with_runtime_authorized(socket, fn ->
      rejected_read_reply(socket, nil, audit_correlation(payload), :invalid_request)
    end)
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  def handle_in("secret:lease_renew", %{"lease_id" => lease_id}, socket) do
    with_runtime_authorized(socket, fn ->
      case LaunchProfile.check(:dynamic_secrets) do
        :ok ->
          {:reply, {:ok, %{lease_id: lease_id, renewed: true}}, socket}

        {:error, :feature_unavailable} ->
          {:reply, {:error, %{reason: "feature_unavailable"}}, socket}
      end
    end)
  end

  def handle_in("pki:client_auth_bundle:get", _payload, socket) do
    with_runtime_authorized(socket, fn ->
      case SecretHub.Core.PKI.ClientAuth.current_bundle() do
        {:ok, bundle} ->
          last_seq =
            case socket.assigns[:agent_id] do
              agent_id when is_binary(agent_id) ->
                case SecretHub.Core.PKI.ClientAuth.get_agent_receipt(agent_id) do
                  {:ok, receipt} -> receipt.observation_sequence
                  _ -> nil
                end

              _ ->
                nil
            end

          payload =
            if is_integer(last_seq) do
              Map.put(bundle, "last_accepted_sequence", last_seq)
            else
              bundle
            end

          {:reply, {:ok, payload}, socket}

        {:error, reason} ->
          {:reply, {:error, %{reason: to_string(reason)}}, socket}
      end
    end)
  end

  def handle_in("pki:client_auth_bundle:receipt", payload, socket) do
    with_runtime_authorized(socket, fn ->
      attrs = Map.put(payload, "agent_id", socket.assigns.agent_id)

      case SecretHub.Core.PKI.ClientAuth.record_bundle_receipt(attrs) do
        {:ok, _receipt} ->
          {:reply, {:ok, %{status: "recorded"}}, socket}

        {:error, reason} ->
          {:reply, {:error, %{reason: to_string(reason)}}, socket}
      end
    end)
  end

  def handle_in("agent:status", _payload, socket) do
    with_runtime_authorized(socket, fn ->
      Logger.info("Agent status event", agent_id: socket.assigns.agent_id)
      {:reply, :ok, socket}
    end)
  end

  def handle_in("error:reported", _payload, socket) do
    with_runtime_authorized(socket, fn ->
      Logger.warning("Agent reported error", agent_id: socket.assigns.agent_id)
      {:reply, :ok, socket}
    end)
  end

  def handle_in("ssh:" <> operation, payload, socket)
      when operation in [
             "identities",
             "authorize_sign",
             "identity_report",
             "authorized_keys",
             "known_hosts",
             "inventory"
           ] do
    with_runtime_authorized(socket, fn ->
      negotiated = Map.get(socket.assigns, :runtime_capabilities, [])

      supported =
        case operation do
          "inventory" ->
            Enum.any?(["ssh_lookup_v1", "ssh_signing_v1"], &(&1 in negotiated))

          op when op in ["identities", "authorize_sign", "identity_report"] ->
            "ssh_signing_v1" in negotiated

          _ ->
            "ssh_lookup_v1" in negotiated
        end

      cond do
        not supported ->
          {:reply, {:error, %{reason: "SSH_UNAVAILABLE"}}, socket}

        not is_map(payload) ->
          {:reply, {:error, %{reason: "FORBIDDEN"}}, socket}

        true ->
          identity = %{
            agent_id: socket.assigns.agent_id,
            certificate_id: socket.assigns.certificate_id
          }

          case SecretHub.Core.SSH.runtime_operation(identity, operation, payload) do
            {:ok, result} ->
              with_runtime_authorized(socket, fn -> {:reply, {:ok, result}, socket} end)

            {:error, :sealed} ->
              {:reply, {:error, %{reason: "VAULT_SEALED"}}, socket}

            {:error, :capability_unavailable} ->
              {:reply, {:error, %{reason: "SSH_UNAVAILABLE"}}, socket}

            {:error, reason} when reason in [:denied, :invalid_request] ->
              {:reply, {:error, %{reason: "FORBIDDEN"}}, socket}

            _ ->
              {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
          end
      end
    end)
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  def handle_in(event, _payload, socket) do
    {:reply, {:error, %{reason: "unknown_event", event: event}}, socket}
  end

  @impl true
  def handle_info({:ssh_policy_changed, revision}, socket) do
    push(socket, "ssh:policy_changed", %{revision: revision})
    {:noreply, socket}
  end

  def handle_info({:uds_auth_floor_changed, payload}, socket) do
    push(socket, "agent:uds_auth_floor", payload)
    {:noreply, socket}
  end

  @impl true
  def handle_info({:client_auth_bundle_updated, payload}, socket) do
    push(socket, "pki:client_auth_bundle:updated", payload)
    {:noreply, socket}
  end

  @impl true
  def handle_info({:secrethub_agent_disconnect, reason}, socket) do
    {:stop, {:shutdown, reason}, socket}
  end

  @impl true
  def terminate(reason, %{assigns: %{agent_id: agent_id, certificate_id: cert_id}})
      when is_binary(agent_id) and is_binary(cert_id) do
    connection_lock(agent_id, fn ->
      case ConnectionManager.unregister_connection_for_pid(agent_id, self(), reason) do
        status when status in [:ok, :missing] -> Agents.mark_disconnected(agent_id, cert_id)
        :stale -> :ok
      end
    end)

    :ok
  end

  def terminate(_reason, _socket), do: :ok

  defp fetch_assign(socket, key) do
    case socket.assigns[key] do
      nil -> {:error, :missing_assign}
      value -> {:ok, value}
    end
  end

  defp authorize_join(agent_id, cert_id, capabilities) do
    Repo.transaction(fn ->
      # Auth-floor changes lock the epoch before locking any Agent rows.
      AuthorizationVersions.lock_global()

      with :ok <- CertificateRenewal.activate_for_join(agent_id, cert_id),
           {:ok, _} <- Agents.mark_trusted_connected(agent_id, cert_id),
           :ok <-
             UpgradeGates.record_agent_runtime_capabilities(
               %{agent_id: agent_id, certificate_id: cert_id},
               capabilities
             ) do
        UpgradeGates.minimum_uds_auth_version()
      else
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp admit_connection(agent_id, metadata, capabilities) do
    # Order admission and registry writes for this Agent inside this Core instance.
    connection_lock(agent_id, fn ->
      with {:ok, minimum_uds_auth_version} <-
             authorize_join(agent_id, metadata.certificate_id, capabilities),
           :ok <-
             ConnectionManager.register_connection(
               agent_id,
               metadata.certificate_serial,
               self(),
               metadata
             ) do
        {:ok, minimum_uds_auth_version}
      end
    end)
  end

  defp connection_lock(agent_id, callback) do
    :global.trans({{__MODULE__, agent_id}, self()}, callback, [node()])
  end

  defp renewal_error(reason)
       when reason in [:invalid_csr, :renewal_pending, :runtime_not_authorized],
       do: Atom.to_string(reason)

  defp renewal_error(reason) do
    failure = if is_atom(reason), do: reason, else: :persistence_failure
    Logger.warning("Agent certificate renewal unavailable", reason: failure)
    "renewal_unavailable"
  end

  defp local_read_reply(socket, payload) do
    identity = %{agent_id: socket.assigns.agent_id, certificate_id: socket.assigns.certificate_id}
    correlation = audit_correlation(payload)

    with {:ok, principal} <-
           RuntimePrincipal.resolve_agent_runtime_principal(identity, correlation),
         {:ok, result} <-
           RuntimeAuthorization.authorize_agent_static_read(
             principal,
             payload["path"],
             payload["known_revision"],
             correlation
           ) do
      {:reply, {:ok, result}, socket}
    else
      {:error, reason} -> {:reply, {:error, application_failure(reason)}, socket}
    end
  end

  defp dispatch_credential(socket, operation, payload) do
    cond do
      "host_credentials_v1" not in (socket.assigns[:runtime_capabilities] || []) ->
        {:reply, {:error, %{reason: "INCOMPATIBLE_VERSION"}}, socket}

      not is_map(payload) ->
        {:reply, {:error, credential_failure(:invalid_request)}, socket}

      true ->
        credential_reply(socket, operation, payload)
    end
  end

  defp credential_reply(socket, operation, payload) do
    identity = %{agent_id: socket.assigns.agent_id, certificate_id: socket.assigns.certificate_id}
    correlation = audit_correlation(payload)
    params = Map.drop(payload, ["audit_request_id", "audit_attempt_id"])

    with {:ok, principal} <-
           CredentialTimings.measure(:principal, fn ->
             RuntimePrincipal.resolve_agent_runtime_principal(identity, correlation)
           end),
         {:ok, result} <-
           HostCredentials.execute(principal, "credential_" <> operation, params, correlation) do
      {:reply, {:ok, result}, socket}
    else
      {:error, reason} -> {:reply, {:error, credential_failure(reason)}, socket}
    end
  end

  defp secret_write_reply(socket, operation, payload) do
    identity = %{agent_id: socket.assigns.agent_id, certificate_id: socket.assigns.certificate_id}
    correlation = audit_correlation(payload)
    params = Map.drop(payload, ["audit_request_id", "audit_attempt_id"])
    action = if operation == "write", do: "secret_put", else: "secret_delete"

    with {:ok, principal} <-
           RuntimePrincipal.resolve_agent_runtime_principal(identity, correlation),
         {:ok, result} <- AgentSecretWrites.execute(principal, action, params, correlation) do
      {:reply, {:ok, result}, socket}
    else
      {:error, reason} -> {:reply, {:error, credential_failure(reason)}, socket}
    end
  end

  # Consumers may reuse local material on a transient outage. Core's refusal to
  # deliver a managed certificate must reach them as a denial.
  defp credential_failure(reason)
       when reason in [:certificate_quarantined, :certificate_expired, :unknown_managed_material],
       do: credential_failure(:permission_denied)

  defp credential_failure(reason) do
    %{
      reason: credential_error(reason),
      audit_reason_code: Event.reason(reason, 2),
      audit_outcome:
        if(
          credential_error(reason) in ~w(FORBIDDEN UNAUTHORIZED INVALID_REQUEST READ_ONLY INCOMPATIBLE_VERSION),
          do: "denied",
          else: "error"
        )
    }
  end

  defp credential_error(:not_found), do: "NOT_FOUND"
  defp credential_error(:ambiguous), do: "AMBIGUOUS"
  defp credential_error(:read_only), do: "READ_ONLY"
  defp credential_error(:invalid_request), do: "INVALID_REQUEST"
  defp credential_error(:invalid_value), do: "INVALID_VALUE"
  defp credential_error(:secret_not_found), do: "SOURCE_UNAVAILABLE"
  defp credential_error(:conflict), do: "CONFLICT"
  defp credential_error(reason), do: application_error(reason)

  defp application_read_reply(socket, path, payload) do
    identity = %{agent_id: socket.assigns.agent_id, certificate_id: socket.assigns.certificate_id}
    correlation = audit_correlation(payload)

    with version when version in [1, 2] <- payload["local_auth_version"],
         {:ok, principal} <-
           RuntimePrincipal.resolve_runtime_principal(
             identity,
             payload["app_id"],
             payload["certificate_fingerprint"],
             correlation
           ),
         {:ok, result} <-
           RuntimeAuthorization.authorize_static_read(
             %{principal | local_auth_version: version},
             path,
             payload["known_revision"],
             correlation
           ) do
      {:reply, {:ok, result}, socket}
    else
      {:error, reason} -> {:reply, {:error, application_failure(reason)}, socket}
      _ -> rejected_read_reply(socket, path, correlation, :incompatible_version)
    end
  rescue
    _ -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
  end

  defp static_read_reply(socket, path, payload) do
    cond do
      Map.has_key?(payload, "app_id") or Map.has_key?(payload, "certificate_fingerprint") ->
        application_read_reply(socket, path, payload)

      Application.get_env(:secrethub_core, :launch_profile) == :single_operator ->
        rejected_read_reply(socket, path, audit_correlation(payload), :incompatible_version)

      true ->
        legacy_read_reply(socket, path, audit_correlation(payload))
    end
  end

  defp legacy_read_reply(socket, path, correlation) do
    Repo.transaction(fn ->
      # Serialize the floor check and legacy authorization with cutover writers,
      # holding the shared epoch until the authorized read result commits.
      epoch = Repo.one!(from(e in AuthorizationEpoch, where: e.id == 1, lock: "FOR SHARE"))

      legacy_read_at_floor(epoch, socket, path, correlation)
    end)
    |> case do
      {:ok, reply} -> reply
      {:error, _} -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
    end
  end

  defp legacy_read_at_floor(%{minimum_uds_auth_version: 2}, socket, path, correlation),
    do: rejected_read_reply(socket, path, correlation, :incompatible_version)

  defp legacy_read_at_floor(_, socket, path, correlation),
    do: with_runtime_authorized(socket, fn -> read_secret_reply(socket, path, correlation) end)

  defp application_error(:incompatible_version), do: "INCOMPATIBLE_VERSION"
  defp application_error(:sealed), do: "VAULT_SEALED"
  defp application_error(:permission_denied), do: "FORBIDDEN"

  defp application_error(reason) when reason in [:revoked, :disabled, :expired],
    do: "UNAUTHORIZED"

  defp application_error(reason)
       when reason in [
              :invalid_principal,
              :invalid_fingerprint,
              :invalid_application,
              :invalid_agent,
              :invalid_certificate
            ],
       do: "UNAUTHORIZED"

  defp application_error(reason)
       when reason in [:invalid_request, :invalid_path, :invalid_revision, :not_found],
       do: "FORBIDDEN"

  defp application_error(_), do: "UNAVAILABLE"

  defp application_failure(reason) do
    denied =
      reason in [
        :permission_denied,
        :invalid_path,
        :invalid_revision,
        :invalid_principal,
        :invalid_fingerprint,
        :invalid_application,
        :invalid_agent,
        :invalid_certificate,
        :incompatible_version,
        :revoked,
        :disabled,
        :expired
      ]

    %{
      reason: application_error(reason),
      audit_reason_code: Event.reason(reason),
      audit_outcome: if(denied, do: "denied", else: "error")
    }
  end

  defp read_secret_reply(socket, secret_path, correlation) do
    # The original helper has independent policy and Vault checks. Require the
    # new observation transaction to commit before any of its data is released.
    case audited_legacy_read(socket, secret_path, correlation) do
      {:ok, secret_data} ->
        # Deliberate second check: authorization may have been revoked
        # while the secret was being read; never release decrypted data
        # past a revocation.
        with_runtime_authorized(socket, fn ->
          {:reply, {:ok, %{path: secret_path, data: secret_data}}, socket}
        end)

      {:error, reason} ->
        {:reply, {:error, %{reason: application_error(reason), path: secret_path}}, socket}
    end
  end

  defp audited_legacy_read(socket, path, correlation) do
    attrs =
      Map.merge(correlation, %{
        agent_id: socket.assigns.agent_id,
        secret_path: Event.safe_path(path),
        phase: "core_decision",
        identity_status: "unverified",
        attribution: "none",
        outcome: "unknown",
        reason_code: "none",
        operation: "read",
        cache_status: "none"
      })

    Repo.transaction(fn ->
      # Acquire access/chain locks before the legacy helper's unchecked append.
      record_legacy_observation!(%{attrs | phase: "admitted"})

      result = Secrets.get_secret_for_entity(socket.assigns.agent_id, path, %{})
      {outcome, reason} = legacy_read_outcome(result)
      decision = %{attrs | outcome: outcome, reason_code: reason}
      record_legacy_observation!(decision)

      if outcome == "success" do
        record_legacy_observation!(%{decision | phase: "core_access"})
      end

      result
    end)
    |> case do
      {:ok, result} -> result
      {:error, _} -> {:error, :audit_unavailable}
    end
  end

  defp record_legacy_observation!(attrs) do
    case AccessAudit.record_core(attrs) do
      {:ok, _} -> :ok
      _ -> Repo.rollback(:audit_unavailable)
    end
  end

  defp legacy_read_outcome({:ok, _}), do: {"success", "allowed"}
  defp legacy_read_outcome({:error, :permission_denied}), do: {"denied", "permission_denied"}
  defp legacy_read_outcome({:error, reason}), do: {"error", Event.reason(reason)}

  defp rejected_read_reply(socket, path, correlation, reason) do
    attrs =
      Map.merge(correlation, %{
        agent_id: socket.assigns.agent_id,
        secret_path: Event.safe_path(path),
        phase: "core_decision",
        identity_status: "unverified",
        attribution: "none",
        outcome: "denied",
        reason_code: Event.reason(reason)
      })

    case AccessAudit.record_core(attrs) do
      {:ok, _} -> {:reply, {:error, %{reason: application_error(reason)}}, socket}
      {:error, _} -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
    end
  end

  defp audit_correlation(payload) when is_map(payload) do
    Map.new([request_id: "audit_request_id", attempt_id: "audit_attempt_id"], fn {field, key} ->
      id =
        case Ecto.UUID.cast(payload[key]) do
          {:ok, id} -> id
          :error -> Ecto.UUID.generate()
        end

      {field, id}
    end)
  end

  defp audit_correlation(_), do: audit_correlation(%{})

  defp authorized_audit_batch(socket, payload) do
    cond do
      "access_audit_v1" not in (socket.assigns[:runtime_capabilities] || []) ->
        {:reply, {:error, %{reason: "unsupported_schema"}}, socket}

      not is_map(payload) or Enum.any?(Map.keys(payload), &(&1 not in ["events", "health"])) ->
        {:reply, {:error, %{reason: "invalid_event"}}, socket}

      not workload_capable?(socket) and workload_audit?(payload) ->
        {:reply, {:error, %{reason: "unsupported_schema"}}, socket}

      true ->
        CredentialTimings.run(:batch, fn -> audit_batch_reply(socket, payload) end)
    end
  end

  defp audit_batch_reply(socket, payload) do
    identity = %{
      agent_id: socket.assigns.agent_id,
      certificate_id: socket.assigns.certificate_id
    }

    case AccessAudit.ingest(identity, payload["events"], payload["health"]) do
      {:ok, acknowledgement} ->
        Telemetry.emit(
          :ingestion_result,
          %{count: 1, duplicates: length(acknowledgement.duplicates)},
          %{source: "core", outcome: "success"}
        )

        {:reply, {:ok, acknowledgement}, socket}

      {:error, reason} ->
        audit_failure(socket, reason)
    end
  end

  defp audit_failure(socket, reason) do
    disposition = audit_error(reason)

    Telemetry.emit(:ingestion_result, %{count: 1}, %{
      source: "core",
      outcome: "error",
      reason_code: disposition
    })

    {:reply, {:error, %{reason: disposition}}, socket}
  end

  defp workload_capable?(socket),
    do: @workload_capability in (socket.assigns[:runtime_capabilities] || [])

  defp workload_audit?(%{"events" => events}) when is_list(events),
    do:
      events
      |> Enum.take(Event.max_batch_events())
      |> Enum.any?(&match?(%{"schema_version" => 3}, &1))

  defp workload_audit?(_), do: false

  defp run_credential_read(handler, socket) do
    case CredentialTimings.run(:read, fn -> IngestionGate.read(handler) end) do
      :busy -> {:reply, {:error, %{reason: "UNAVAILABLE"}}, socket}
      response -> response
    end
  end

  defp audit_error(reason) when reason in [:event_conflict, :sequence_conflict],
    do: "event_conflict"

  defp audit_error(:audit_busy), do: "audit_busy"
  defp audit_error(:outside_retention), do: "outside_retention"

  defp audit_error(reason) when reason in [:storage_unavailable, :audit_unavailable],
    do: "audit_unavailable"

  defp audit_error(_), do: "invalid_event"

  defp with_runtime_authorized(socket, callback) do
    case Agents.authorize_runtime(socket.assigns.agent_id, socket.assigns.certificate_id) do
      :ok ->
        callback.()

      {:error, reason} ->
        {:stop, {:shutdown, reason}, {:error, runtime_unauthorized_payload(reason)}, socket}
    end
  end

  defp runtime_unauthorized_payload(_reason) do
    %{reason: "runtime_not_authorized"}
  end
end
