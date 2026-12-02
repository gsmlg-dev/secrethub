defmodule SecretHub.Shared.Kubernetes.WorkloadRequest do
  @moduledoc "The bounded Agent assertion and static path contract for Kubernetes runtime reads."

  @capability "kubernetes_read_v1"
  @assertion ~w(cluster_id node_name node_uid namespace service_account_name service_account_uid pod_name pod_uid verified_at expires_at)
  @request @assertion ++ ~w(path audit_request_id audit_attempt_id)
  @keys Enum.map(@request, &String.to_atom/1)
  @enforce_keys @keys
  defstruct @keys

  @dns_label ~r/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/
  @path ~r/\A[a-z0-9-]+(?:\.[a-z0-9-]+)*\z/
  @field ~r/\A[A-Za-z0-9_.-]{1,128}\z/
  @controls ~r/[\p{Cc}]/u

  def capability, do: @capability

  def validate(payload, now \\ DateTime.utc_now())

  def validate(payload, %DateTime{} = now) when is_map(payload) do
    with true <- exact_keys?(payload, @request),
         true <- path?(payload["path"]),
         true <- uuid?(payload["audit_request_id"]),
         true <- uuid?(payload["audit_attempt_id"]),
         {:ok, assertion} <- validate_assertion(Map.take(payload, @assertion), now) do
      normalized = Map.merge(payload, assertion)
      {:ok, struct!(__MODULE__, Enum.map(@keys, &{&1, normalized[Atom.to_string(&1)]}))}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  def validate(_, _), do: {:error, :invalid_workload}

  def validate_assertion(assertion, now \\ DateTime.utc_now())

  def validate_assertion(assertion, %DateTime{} = now) when is_map(assertion) do
    with true <- exact_keys?(assertion, @assertion),
         true <- uuid?(assertion["cluster_id"]),
         true <- node_name?(assertion["node_name"]),
         true <- uid?(assertion["node_uid"]),
         true <- namespace?(assertion["namespace"]),
         true <- service_account_name?(assertion["service_account_name"]),
         true <- uid?(assertion["service_account_uid"]),
         true <- pod_name?(assertion["pod_name"]),
         true <- uid?(assertion["pod_uid"]),
         {:ok, verified_at, 0} <- parse_time(assertion["verified_at"]),
         {:ok, expires_at, 0} <- parse_time(assertion["expires_at"]),
         true <- DateTime.diff(expires_at, verified_at, :microsecond) in 1..30_000_000,
         true <- DateTime.diff(verified_at, now, :microsecond) <= 5_000_000,
         :gt <- DateTime.compare(expires_at, now) do
      {:ok, %{assertion | "verified_at" => verified_at, "expires_at" => expires_at}}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  def validate_assertion(_, _), do: {:error, :invalid_workload}

  def path?(value) when is_binary(value) and byte_size(value) in 1..500,
    do: Regex.match?(@path, value)

  def path?(_), do: false

  def field?(value) when is_binary(value) and byte_size(value) in 1..128,
    do: Regex.match?(@field, value)

  def field?(_), do: false

  def uuid?(value) when is_binary(value) and byte_size(value) == 36,
    do: Ecto.UUID.cast(value) == {:ok, value}

  def uuid?(_), do: false

  def uid?(value) when is_binary(value) and byte_size(value) in 1..128,
    do: String.valid?(value) and not Regex.match?(@controls, value)

  def uid?(_), do: false

  def namespace?(value) when is_binary(value) and byte_size(value) in 1..63,
    do: Regex.match?(@dns_label, value)

  def namespace?(_), do: false

  def node_name?(value), do: dns_subdomain?(value)
  def pod_name?(value), do: dns_subdomain?(value)
  def service_account_name?(value), do: dns_subdomain?(value)

  defp dns_subdomain?(value) when is_binary(value) and byte_size(value) in 1..253,
    do: value |> :binary.split(".", [:global]) |> Enum.all?(&Regex.match?(@dns_label, &1))

  defp dns_subdomain?(_), do: false

  defp exact_keys?(map, keys),
    do: map_size(map) == length(keys) and Enum.all?(keys, &Map.has_key?(map, &1))

  defp parse_time(time) when is_binary(time) and byte_size(time) in 20..35,
    do: DateTime.from_iso8601(time)

  defp parse_time(_), do: :error
end
