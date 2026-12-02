defmodule SecretHub.Core.KubernetesBindings do
  @moduledoc "Operator-managed cluster, Node, and ServiceAccount delegation."

  import Ecto.Query

  alias Ecto.Changeset
  alias SecretHub.Core.{Audit, AuthorizationVersions, Policies, PolicyEvaluator, Repo}
  alias SecretHub.Shared.Kubernetes.WorkloadRequest

  alias SecretHub.Shared.Schemas.{
    KubernetesCluster,
    KubernetesNodeBinding,
    KubernetesWorkloadBinding,
    UpgradeGate
  }

  @schemas %{
    "clusters" => {KubernetesCluster, ~w(name enabled)},
    "nodes" => {KubernetesNodeBinding, ~w(cluster_id agent_id node_name node_uid enabled)},
    "workloads" =>
      {KubernetesWorkloadBinding,
       ~w(cluster_id namespace service_account_name service_account_uid enabled)}
  }
  @default_actor "operator:kubernetes"

  @doc "Reports whether migrated Core bindings and typed authorization are usable."
  def ready? do
    match?(
      {:ok, %{rows: [[true]]}},
      Repo.query("SELECT to_regclass('kubernetes_workload_bindings') IS NOT NULL")
    ) and
      Repo.exists?(from(g in UpgradeGate, where: g.name == "typed_runtime_authorization"))
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> false
  end

  def fetch(kind, id) do
    with {:ok, {schema, _}} <- schema(kind), do: fetch_record(schema, id)
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> {:error, :storage_unavailable}
  end

  def create(kind, attrs, actor \\ @default_actor) do
    with {:ok, {schema, fields}} <- schema(kind),
         fields <- if(kind == "clusters", do: ["id" | fields], else: fields),
         :ok <- accepted_attrs(attrs, fields) do
      write(fn -> insert_record(schema, kind, attrs, actor) end)
    end
  end

  def update(kind, id, attrs, actor \\ @default_actor) do
    with {:ok, {schema, fields}} <- schema(kind),
         :ok <- accepted_attrs(attrs, fields) do
      write(fn -> change_record(schema, kind, id, attrs, actor) end)
    end
  end

  @doc "Creates a policy scoped only to the exact workload binding."
  def create_policy(workload_id, attrs, actor \\ @default_actor) do
    with :ok <- accepted_attrs(attrs, ~w(name allowed_secrets deny_policy)),
         %{"name" => name, "allowed_secrets" => paths} <- attrs,
         true <- is_binary(name) and byte_size(name) in 1..128,
         true <- valid_patterns?(paths),
         deny <- Map.get(attrs, "deny_policy", false),
         true <- is_boolean(deny) do
      policy = %{
        name: name,
        deny_policy: deny,
        created_by: actor,
        policy_document: %{
          "version" => "1.0",
          "allowed_secrets" => paths,
          "allowed_operations" => ["read"]
        }
      }

      write(fn -> insert_policy(workload_id, policy, actor) end)
    else
      _ -> {:error, :invalid_request}
    end
  end

  def describe(%KubernetesCluster{} = cluster),
    do: Map.take(cluster, [:id, :name, :enabled, :revision])

  def describe(%KubernetesNodeBinding{} = binding),
    do:
      Map.take(binding, [:id, :cluster_id, :agent_id, :node_name, :node_uid, :enabled, :revision])

  def describe(%KubernetesWorkloadBinding{} = binding) do
    binding
    |> Map.take([
      :id,
      :cluster_id,
      :namespace,
      :service_account_name,
      :service_account_uid,
      :enabled,
      :revision
    ])
    |> Map.put(:policy_subject, KubernetesWorkloadBinding.subject(binding.id))
  end

  @doc false
  def resolve(%WorkloadRequest{} = request, agent_id) do
    # The caller holds the authorization epoch and Agent identity locks. Lock
    # delegation rows in the same order for every read.
    with %KubernetesCluster{} <- lock_cluster(request.cluster_id),
         %KubernetesNodeBinding{} <- lock_node(request, agent_id),
         %KubernetesWorkloadBinding{} = binding <- lock_workload(request) do
      {:ok, binding}
    else
      nil -> {:error, :binding_denied}
    end
  end

  defp lock_cluster(id) do
    Repo.one(from(c in KubernetesCluster, where: c.id == ^id and c.enabled, lock: "FOR SHARE"))
  end

  defp lock_node(request, agent_id) do
    Repo.one(
      from(n in KubernetesNodeBinding,
        where:
          n.agent_id == ^agent_id and n.cluster_id == ^request.cluster_id and
            n.node_name == ^request.node_name and n.node_uid == ^request.node_uid and n.enabled,
        lock: "FOR SHARE"
      )
    )
  end

  defp lock_workload(request) do
    Repo.one(
      from(w in KubernetesWorkloadBinding,
        where:
          w.cluster_id == ^request.cluster_id and w.namespace == ^request.namespace and
            w.service_account_name == ^request.service_account_name and
            w.service_account_uid == ^request.service_account_uid and w.enabled,
        lock: "FOR SHARE"
      )
    )
  end

  defp schema(kind) do
    case Map.fetch(@schemas, kind) do
      {:ok, definition} -> {:ok, definition}
      :error -> {:error, :not_found}
    end
  end

  defp fetch_record(schema, id) do
    if WorkloadRequest.uuid?(id) do
      case Repo.get(schema, id) do
        nil -> {:error, :not_found}
        binding -> {:ok, binding}
      end
    else
      {:error, :not_found}
    end
  end

  defp insert_record(schema, kind, attrs, actor) do
    struct(schema)
    |> schema.changeset(attrs)
    |> Repo.insert()
    |> checked_record(kind, "created", actor)
  end

  defp change_record(schema, kind, id, attrs, actor) do
    case fetch_record(schema, id) do
      {:ok, current} -> update_record(schema.changeset(current, attrs), kind, actor)
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  defp insert_policy(workload_id, attrs, actor) do
    with {:ok, binding} <- fetch_record(KubernetesWorkloadBinding, workload_id),
         subject = KubernetesWorkloadBinding.subject(binding.id),
         {:ok, policy} <- Policies.create_policy(Map.put(attrs, :entity_bindings, [subject])) do
      audit!(binding, "workloads", "policy_created", actor)
      policy
    else
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  defp update_record(%Changeset{valid?: true, changes: changes, data: binding}, _, _)
       when map_size(changes) == 0,
       do: binding

  defp update_record(changeset, kind, actor),
    do: changeset |> Repo.update() |> checked_record(kind, "updated", actor)

  defp checked_record({:ok, binding}, kind, action, actor) do
    audit!(binding, kind, action, actor)
    binding
  end

  defp checked_record({:error, changeset}, _kind, _action, _actor), do: Repo.rollback(changeset)

  defp audit!(binding, kind, action, actor) do
    case Audit.log_event(%{
           event_type: "kubernetes.binding_changed",
           actor_type: "admin",
           actor_id: actor,
           hash_version: 2,
           event_data: %{
             "action" => action,
             "kind" => kind,
             "id" => binding.id,
             "revision" => binding.revision,
             "enabled" => binding.enabled
           }
         }) do
      {:ok, _} -> :ok
      {:error, _} -> Repo.rollback(:audit_unavailable)
    end
  end

  defp write(operation) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()
      operation.()
    end)
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> {:error, :audit_unavailable}
  end

  defp accepted_attrs(attrs, fields) when is_map(attrs) and map_size(attrs) > 0 do
    if Enum.all?(Map.keys(attrs), &(&1 in fields)), do: :ok, else: {:error, :invalid_request}
  end

  defp accepted_attrs(_, _), do: {:error, :invalid_request}

  defp valid_patterns?(paths) when is_list(paths) and length(paths) in 1..32,
    do:
      Enum.all?(
        paths,
        &(is_binary(&1) and byte_size(&1) <= 512 and PolicyEvaluator.valid_runtime_pattern?(&1))
      )

  defp valid_patterns?(_), do: false
end
