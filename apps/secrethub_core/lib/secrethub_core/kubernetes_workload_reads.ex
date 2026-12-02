defmodule SecretHub.Core.KubernetesWorkloadReads do
  @moduledoc "Authorizes fresh Kubernetes workload reads under the runtime authorization locks."

  import Ecto.Query

  alias SecretHub.Core.{
    AccessAudit,
    Agents,
    AuthorizationVersions,
    KubernetesBindings,
    KubernetesWorkloadPrincipal,
    Repo,
    RuntimeAuthorization
  }

  alias SecretHub.Shared.AccessAudit.{Event, Telemetry}
  alias SecretHub.Shared.Kubernetes.WorkloadRequest
  alias SecretHub.Shared.Schemas.{Agent, Certificate, KubernetesWorkloadBinding, UpgradeGate}
  alias SecretHub.Shared.StaticSecretWrites

  @denied ~w(invalid_workload binding_denied permission_denied unauthorized revoked disabled expired)a

  def authorize(%{agent_id: agent_public_id, certificate_id: certificate_id}, payload)
      when is_binary(agent_public_id) and byte_size(agent_public_id) in 1..128 and
             is_binary(certificate_id) do
    started = System.monotonic_time(:microsecond)

    Repo.transaction(
      fn ->
        case WorkloadRequest.validate(payload) do
          {:ok, request} ->
            {principal, result} = authorize_request(agent_public_id, certificate_id, request)
            audited(agent_public_id, request, principal, result, started)

          {:error, reason} ->
            audited(
              agent_public_id,
              rejection_correlation(payload),
              nil,
              {:error, reason},
              started
            )
        end
      end,
      timeout: 5_000
    )
    |> case do
      {:ok, decision} -> decision
      {:error, reason} -> {:error, reason}
    end
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> {:error, :audit_unavailable}
  catch
    :exit, _ -> {:error, :audit_unavailable}
  end

  def authorize(_, _), do: {:error, :unauthorized}

  defp authorize_request(agent_public_id, certificate_id, request) do
    with {:ok, agent} <- lock_agent(agent_public_id, certificate_id),
         %UpgradeGate{} <- Repo.get_by(UpgradeGate, name: "typed_runtime_authorization"),
         {:ok, binding} <- KubernetesBindings.resolve(request, agent.id),
         :gt <- DateTime.compare(request.expires_at, DateTime.utc_now()) do
      authorization = AuthorizationVersions.lock_workload_for_share(Repo, binding.id)

      principal = %KubernetesWorkloadPrincipal{
        agent_id: agent.id,
        cluster_id: request.cluster_id,
        node_uid: request.node_uid,
        namespace: request.namespace,
        service_account_uid: request.service_account_uid,
        pod_uid: request.pod_uid,
        binding_id: binding.id,
        binding_revision: authorization.version
      }

      {principal, read(principal, request.path)}
    else
      nil -> {nil, {:error, :authorization_unavailable}}
      {:error, _} = error -> {nil, error}
      _ -> {nil, {:error, :invalid_workload}}
    end
  end

  defp lock_agent(public_id, certificate_id) do
    with true <- WorkloadRequest.uuid?(certificate_id),
         %Agent{id: id} <- Repo.get_by(Agent, agent_id: public_id) do
      AuthorizationVersions.lock_agent_for_share(Repo, id)

      with %Agent{} = agent <- Repo.one(from(a in Agent, where: a.id == ^id, lock: "FOR SHARE")),
           %Certificate{entity_type: "agent"} = certificate <-
             Repo.one(from(c in Certificate, where: c.id == ^certificate_id, lock: "FOR SHARE")),
           :ok <- Agents.authorize_runtime(public_id, certificate_id),
           :ok <- certificate_window(certificate) do
        {:ok, agent}
      else
        {:error, :certificate_revoked} -> {:error, :revoked}
        {:error, :certificate_expired} -> {:error, :expired}
        {:error, :agent_not_active} -> {:error, :disabled}
        _ -> {:error, :unauthorized}
      end
    else
      _ -> {:error, :unauthorized}
    end
  end

  defp certificate_window(certificate) do
    now = DateTime.utc_now()

    if DateTime.compare(certificate.valid_from, now) != :gt and
         DateTime.compare(certificate.valid_until, now) == :gt,
       do: :ok,
       else: {:error, :certificate_expired}
  end

  defp read(principal, path) do
    subject = KubernetesWorkloadBinding.subject(principal.binding_id)

    # A global allow may authorize an Agent but cannot substitute for the
    # operator assigning a workload policy. Global denies still apply.
    workload_policies =
      subject
      |> RuntimeAuthorization.subject_policies()
      |> Enum.reject(&(&1.entity_bindings == [] and not &1.deny_policy))

    with :ok <-
           RuntimeAuthorization.authorize_subject("agent:" <> principal.agent_id, path, "read"),
         :ok <-
           RuntimeAuthorization.authorize_with_policies(workload_policies, subject, path, "read"),
         {:ok, result} <- RuntimeAuthorization.read_static_secret(path, nil),
         true <- StaticSecretWrites.valid_data?(result.value) do
      {:ok, %{result | value_format: result.value_format || "structured"}}
    else
      false -> {:error, :projection_invalid}
      {:error, reason} when reason in [:initializing, :not_initialized] -> {:error, :sealed}
      {:error, _} = error -> error
    end
  end

  defp audited(agent_public_id, request, principal, result, started) do
    {outcome, reason, version} = decision(result)

    evidence =
      %{
        schema_version: 3,
        principal_type: "kubernetes_workload",
        agent_id: agent_public_id,
        application_id: nil,
        operation: "read",
        phase: "core_decision",
        outcome: outcome,
        reason_code: reason,
        request_id: request.audit_request_id,
        attempt_id: request.audit_attempt_id,
        secret_path: request.path,
        secret_id: RuntimeAuthorization.audit_secret_id(request.path),
        secret_version: version,
        duration_us: System.monotonic_time(:microsecond) - started,
        cache_status: "none"
      }
      |> Map.merge(identity_evidence(principal))

    decision = checked_observation!(evidence)

    Telemetry.emit(
      :authorization_result,
      %{count: 1, duration_us: evidence.duration_us},
      %{
        source: "core",
        operation: "read",
        outcome: outcome,
        reason_code: reason,
        cache_status: "none"
      }
    )

    case result do
      {:ok, value} ->
        checked_observation!(
          Map.merge(evidence, %{phase: "core_access", core_event_id: decision.event_id})
        )

        {:ok,
         Map.merge(value, %{
           workload_binding_id: principal.binding_id,
           workload_binding_revision: principal.binding_revision,
           audit_event_id: decision.event_id
         })}

      {:error, _} ->
        result
    end
  end

  defp decision({:ok, %{version: version}}), do: {"success", "allowed", version}

  defp decision({:error, reason}),
    do: {if(reason in @denied, do: "denied", else: "error"), Event.reason(reason, 3), nil}

  defp identity_evidence(nil), do: %{identity_status: "unverified", attribution: "none"}

  defp identity_evidence(%KubernetesWorkloadPrincipal{} = principal),
    do: %{
      identity_status: "verified",
      attribution: "agent_kubernetes",
      workload_binding_id: principal.binding_id,
      cluster_id: principal.cluster_id,
      node_uid: principal.node_uid,
      kubernetes_namespace: principal.namespace,
      service_account_uid: principal.service_account_uid,
      pod_uid: principal.pod_uid
    }

  defp rejection_correlation(payload) when is_map(payload) do
    %{
      audit_request_id: trusted_uuid(payload["audit_request_id"]),
      audit_attempt_id: trusted_uuid(payload["audit_attempt_id"]),
      path: nil
    }
  end

  defp rejection_correlation(_),
    do: %{audit_request_id: nil, audit_attempt_id: nil, path: nil}

  defp trusted_uuid(value), do: if(WorkloadRequest.uuid?(value), do: value)

  defp checked_observation!(evidence) do
    case AccessAudit.record_core(evidence) do
      {:ok, observation} -> observation
      {:error, _} -> Repo.rollback(:audit_unavailable)
    end
  end
end
