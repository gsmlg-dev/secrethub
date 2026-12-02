defmodule SecretHub.Agent.Kubernetes.Runtime do
  @moduledoc false

  alias SecretHub.Agent.Kubernetes.{Mount, ProviderSocket}

  def children do
    if System.get_env("SECRET_HUB_AGENT_KUBERNETES_ENABLED") in ["true", "1", "yes"] and
         :os.type() == {:unix, :linux} do
      [
        {DynamicSupervisor, strategy: :one_for_one, name: Mount.sessions(), max_children: 16},
        {ProviderSocket, profile: profile_settings()}
      ]
    else
      []
    end
  end

  defp profile_settings do
    directory = System.get_env("CREDENTIALS_DIRECTORY")

    %{
      cluster_id: System.get_env("SECRET_HUB_AGENT_KUBERNETES_CLUSTER_ID"),
      node_name: System.get_env("SECRET_HUB_AGENT_KUBERNETES_NODE_NAME"),
      node_uid: System.get_env("SECRET_HUB_AGENT_KUBERNETES_NODE_UID"),
      audience: System.get_env("SECRET_HUB_AGENT_KUBERNETES_AUDIENCE", "secrethub"),
      api_url: System.get_env("SECRET_HUB_AGENT_KUBERNETES_API_URL"),
      ca_file: credential(directory, "kubernetes-ca"),
      cert_file: credential(directory, "kubernetes-reviewer-cert"),
      key_file: credential(directory, "kubernetes-reviewer-key")
    }
  end

  defp credential(nil, _name), do: nil
  defp credential(directory, name), do: Path.join(directory, name)
end
