defmodule SecretHub.Core.Operator.Devices do
  @moduledoc """
  Read-only operator device registry for the initial status-only release.

  The operator atomically replaces an external, access-controlled file. Read
  on every request so revocation applies even to an existing TLS connection.
  The registry contains public certificate metadata, never private keys.
  """

  alias SecretHub.Shared.Kubernetes.StrictJSON

  @max_bytes 65_536
  @fields ~w(device_id device_version leaf_sha256 state not_before not_after)
  @fingerprint ~r/\A[0-9a-f]{64}\z/
  @identifier ~r/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z/

  def identifier?(value), do: is_binary(value) and Regex.match?(@identifier, value)

  def lookup(path, environment_id, leaf, now) do
    with true <- valid_leaf?(leaf),
         {:ok, devices} <- load(path, environment_id),
         %{state: "active"} = device <- Map.get(devices, leaf),
         true <- DateTime.compare(device.not_before, now) != :gt,
         true <- DateTime.compare(device.not_after, now) == :gt do
      {:ok, Map.take(device, [:device_id, :device_version])}
    else
      {:error, :registry_unavailable} = error -> error
      _ -> {:error, :forbidden}
    end
  end

  def load(path, environment_id) do
    with {:ok, %{type: :regular, size: size}} when size in 1..@max_bytes <- File.stat(path),
         {:ok, bytes} when is_binary(bytes) <- File.open(path, [:read, :binary], &read/1),
         {:ok, %{"environment_id" => ^environment_id, "devices" => rows} = doc}
         when map_size(doc) == 2 and is_list(rows) and length(rows) <= 128 <-
           StrictJSON.decode(bytes, @max_bytes) do
      index(rows, %{}, MapSet.new())
    else
      _ -> {:error, :registry_unavailable}
    end
  end

  defp read(file), do: IO.binread(file, @max_bytes + 1)

  defp index([], devices, _ids), do: {:ok, devices}

  defp index([row | rows], devices, ids) do
    with {:ok, leaf, device} <- parse(row),
         false <- Map.has_key?(devices, leaf),
         false <- MapSet.member?(ids, device.device_id) do
      index(rows, Map.put(devices, leaf, device), MapSet.put(ids, device.device_id))
    else
      _ -> {:error, :registry_unavailable}
    end
  end

  defp parse(row) when is_map(row) do
    with true <- Enum.sort(Map.keys(row)) == Enum.sort(@fields),
         true <- identifier?(row["device_id"]) and valid_leaf?(row["leaf_sha256"]),
         true <- row["device_version"] in 1..2_147_483_647,
         true <- row["state"] in ["active", "revoked"],
         {:ok, first, 0} <- timestamp(row["not_before"]),
         {:ok, last, 0} <- timestamp(row["not_after"]),
         :lt <- DateTime.compare(first, last) do
      device = %{
        device_id: row["device_id"],
        device_version: row["device_version"],
        state: row["state"],
        not_before: first,
        not_after: last
      }

      {:ok, row["leaf_sha256"], device}
    else
      _ -> :error
    end
  end

  defp parse(_), do: :error

  defp valid_leaf?(leaf), do: is_binary(leaf) and Regex.match?(@fingerprint, leaf)

  defp timestamp(value) when is_binary(value), do: DateTime.from_iso8601(value)
  defp timestamp(_), do: :error
end
