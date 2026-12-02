defmodule SecretHub.Agent.Kubernetes.MountRequest do
  @moduledoc false

  alias SecretHub.Agent.Kubernetes.V1alpha1.MountRequest, as: RPC
  alias SecretHub.Shared.Kubernetes.{Projection, StrictJSON}

  @token_key "csi.storage.k8s.io/serviceAccount.tokens"
  @metadata ~w(csi.storage.k8s.io/pod.name csi.storage.k8s.io/pod.namespace csi.storage.k8s.io/pod.uid csi.storage.k8s.io/serviceAccount.name secretProviderClass)
  @parameters ~w(formatVersion objects)
  @driver ~w(csi.storage.k8s.io/ephemeral providerName)
  @max_json 128 * 1024
  @max_token 16 * 1024

  def parse(%RPC{attributes: attributes, secrets: secrets}, audience)
      when is_binary(attributes) and is_binary(secrets) and
             byte_size(attributes) + byte_size(secrets) <= @max_json do
    with {:ok, attrs} when is_map(attrs) <- StrictJSON.decode(attributes),
         :ok <- validate_attributes(attrs),
         {:ok, projection} <- Projection.parse_parameters(Map.take(attrs, @parameters)),
         {:ok, credentials} <- StrictJSON.decode(secrets),
         {:ok, secret_copy} <- secrets_token(credentials, audience),
         {:ok, attribute_copy} <- optional_token(Map.fetch(attrs, @token_key), audience),
         {:ok, {token, expiry}} <- agree(attribute_copy, secret_copy) do
      {:ok,
       %{
         metadata: Map.take(attrs, @metadata),
         projection: projection,
         token: token,
         expiry: expiry
       }}
    else
      {:error, :projection_invalid} = error -> error
      _ -> {:error, :invalid_workload}
    end
  end

  def parse(_, _), do: {:error, :invalid_workload}

  defp validate_attributes(attrs) do
    if Enum.all?(attrs, fn {key, value} ->
         key in [@token_key | @metadata ++ @parameters ++ @driver] and is_binary(value)
       end) and Map.get(attrs, "providerName", "secrethub") == "secrethub" and
         Map.get(attrs, "csi.storage.k8s.io/ephemeral", "true") == "true" do
      :ok
    else
      {:error, :projection_invalid}
    end
  end

  defp secrets_token(nil, _audience), do: {:ok, nil}
  defp secrets_token(credentials, _audience) when credentials == %{}, do: {:ok, nil}

  defp secrets_token(%{@token_key => token} = credentials, audience)
       when map_size(credentials) == 1,
       do: optional_token({:ok, token}, audience)

  defp secrets_token(_, _), do: :error

  defp optional_token(:error, _audience), do: {:ok, nil}

  defp optional_token({:ok, envelope}, audience) do
    with {:ok, tokens} when is_map(tokens) and map_size(tokens) == 1 <-
           StrictJSON.decode(envelope),
         %{"token" => token, "expirationTimestamp" => timestamp} = entry
         when map_size(entry) == 2 and is_binary(token) and byte_size(token) in 1..@max_token and
                is_binary(timestamp) and byte_size(timestamp) in 20..35 <- tokens[audience],
         {:ok, expiry, 0} <- DateTime.from_iso8601(timestamp) do
      {:ok, {token, expiry}}
    else
      _ -> :error
    end
  end

  defp agree(nil, {_token, _expiry} = copy), do: {:ok, copy}
  defp agree({_token, _expiry} = copy, nil), do: {:ok, copy}

  defp agree({token, first}, {token, second}) do
    if DateTime.compare(first, second) == :eq, do: {:ok, {token, first}}, else: :error
  end

  defp agree(_, _), do: :error
end
