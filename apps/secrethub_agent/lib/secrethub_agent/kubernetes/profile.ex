defmodule SecretHub.Agent.Kubernetes.Profile do
  @moduledoc "Operator-provisioned identity and trust for one delegated Kubernetes node."

  alias SecretHub.Shared.Kubernetes.WorkloadRequest

  @fields ~w(cluster_id node_name node_uid audience api_url ca_file cert_file key_file)a
  @derive {Inspect, except: [:ca_file, :cert_file, :key_file]}
  @enforce_keys @fields
  defstruct @fields

  @type t :: %__MODULE__{
          cluster_id: String.t(),
          node_name: String.t(),
          node_uid: String.t(),
          audience: String.t(),
          api_url: String.t(),
          ca_file: String.t(),
          cert_file: String.t(),
          key_file: String.t()
        }

  @spec new(map() | keyword()) :: {:ok, t()} | {:error, :kubernetes_unavailable}
  def new(config) when is_list(config), do: config |> Map.new() |> new()

  def new(config) when is_map(config) do
    with true <- WorkloadRequest.uuid?(config[:cluster_id]),
         true <- WorkloadRequest.node_name?(config[:node_name]),
         true <- WorkloadRequest.uid?(config[:node_uid]),
         true <- audience?(config[:audience]),
         {:ok, origin} <- https_origin(config[:api_url]),
         true <- Enum.all?([:ca_file, :cert_file, :key_file], &credential_file?(config[&1])) do
      {:ok, struct!(__MODULE__, config |> Map.take(@fields) |> Map.put(:api_url, origin))}
    else
      _ -> {:error, :kubernetes_unavailable}
    end
  end

  def new(_), do: {:error, :kubernetes_unavailable}

  defp audience?(audience) when is_binary(audience) and byte_size(audience) in 1..253,
    do: String.valid?(audience) and not Regex.match?(~r/[\p{Cc}\s]/u, audience)

  defp audience?(_), do: false

  defp https_origin(raw) when is_binary(raw) and byte_size(raw) in 1..2048 do
    with {:ok, %URI{scheme: "https", userinfo: nil, fragment: nil, query: nil, path: path} = uri} <-
           URI.new(raw),
         true <- path in [nil, "/"],
         true <- uri.port in 1..65_535 and api_host?(uri.host) do
      {:ok, URI.to_string(%{uri | path: nil})}
    else
      _ -> {:error, :invalid_origin}
    end
  end

  defp https_origin(_), do: {:error, :invalid_origin}

  defp api_host?(host) when is_binary(host) and byte_size(host) in 1..253 do
    WorkloadRequest.node_name?(String.downcase(host)) or
      match?({:ok, _}, :inet.parse_address(String.to_charlist(host)))
  end

  defp api_host?(_), do: false

  defp credential_file?(path) when is_binary(path) and byte_size(path) in 1..4096 do
    String.starts_with?(path, "/") and not String.starts_with?(Path.expand(path), "/nix/store/") and
      match?(
        {:ok, %File.Stat{type: :regular, access: access, size: size}}
        when access in [:read, :read_write] and size in 1..131_072,
        File.lstat(path, time: :posix)
      )
  end

  defp credential_file?(_), do: false
end
