defmodule SecretHub.Shared.Kubernetes.StrictJSON do
  @moduledoc "Bounded JSON decoding that rejects duplicate keys and redacts decoder failures."

  @max_depth 32

  def decode(bytes, limit \\ 128 * 1024)

  def decode(bytes, limit) when is_binary(bytes) and byte_size(bytes) <= limit do
    case Jason.decode(bytes, objects: :ordered_objects, strings: :copy) do
      {:ok, value} -> convert(value, @max_depth)
      _ -> {:error, :invalid_json}
    end
  rescue
    _ -> {:error, :invalid_json}
  end

  def decode(_, _), do: {:error, :invalid_json}

  defp convert(_, 0), do: {:error, :invalid_json}

  defp convert(%Jason.OrderedObject{values: entries}, depth) do
    Enum.reduce_while(entries, {:ok, %{}}, fn {key, value}, {:ok, acc} ->
      with false <- Map.has_key?(acc, key),
           {:ok, decoded} <- convert(value, depth - 1) do
        {:cont, {:ok, Map.put(acc, key, decoded)}}
      else
        _ -> {:halt, {:error, :invalid_json}}
      end
    end)
  end

  defp convert(values, depth) when is_list(values) do
    values
    |> Enum.reduce_while({:ok, []}, fn value, {:ok, acc} ->
      case convert(value, depth - 1) do
        {:ok, decoded} -> {:cont, {:ok, [decoded | acc]}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, reversed} -> {:ok, Enum.reverse(reversed)}
      error -> error
    end
  end

  defp convert(value, _depth), do: {:ok, value}
end
