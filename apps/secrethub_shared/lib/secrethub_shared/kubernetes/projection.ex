defmodule SecretHub.Shared.Kubernetes.Projection do
  @moduledoc "The versioned, read-only Kubernetes static-secret file projection."

  alias SecretHub.Shared.Kubernetes.{StrictJSON, WorkloadRequest}

  @max_sources 16
  @max_files 64
  @max_contents 256 * 1024
  @controls ~r/\p{Cc}/u

  def max_contents, do: @max_contents

  def parse_parameters(%{"formatVersion" => "1", "objects" => json} = params)
      when map_size(params) == 2 do
    with {:ok, objects} when is_list(objects) <- StrictJSON.decode(json),
         true <- length(objects) in 1..@max_sources,
         {:ok, sources} <- collect(objects, &source/1),
         true <- unique?(Enum.map(sources, & &1.path)),
         files = Enum.flat_map(sources, & &1.files),
         true <- length(files) <= @max_files,
         true <- disjoint_files?(files) do
      {:ok, sources}
    else
      _ -> {:error, :projection_invalid}
    end
  end

  def parse_parameters(_), do: {:error, :projection_invalid}

  def render(source, value, budget \\ @max_contents)

  def render(%{files: files}, value, budget) when is_map(value) and budget >= 0 do
    files
    |> Enum.reduce_while({:ok, [], budget}, fn file, {:ok, acc, remaining} ->
      case render_file(file, value, remaining) do
        {:ok, rendered} ->
          {:cont, {:ok, [rendered | acc], remaining - byte_size(rendered.contents)}}

        {:error, _} = error ->
          {:halt, error}
      end
    end)
    |> case do
      {:ok, values, _} -> {:ok, Enum.reverse(values)}
      error -> error
    end
  end

  def render(_, _, _), do: {:error, :projection_invalid}

  defp source(%{"path" => path, "files" => files} = source)
       when map_size(source) == 2 and is_list(files) do
    with true <- WorkloadRequest.path?(path),
         true <- length(files) in 1..@max_files,
         {:ok, files} <- collect(files, &file/1) do
      {:ok, %{path: path, files: files}}
    else
      _ -> {:error, :projection_invalid}
    end
  end

  defp source(_), do: {:error, :projection_invalid}

  defp file(%{"file" => path} = config) do
    {mode, config} = Map.pop(config, "fileMode", "0444")

    with true <- safe_file?(path),
         {:ok, mode} <- file_mode(mode),
         {:ok, selection} <- selection(Map.delete(config, "file")) do
      {:ok, %{path: path, mode: mode, selection: selection}}
    else
      _ -> {:error, :projection_invalid}
    end
  end

  defp file(_), do: {:error, :projection_invalid}

  defp selection(%{"format" => "text", "field" => field} = config)
       when map_size(config) == 2 do
    if WorkloadRequest.field?(field), do: {:ok, {:text, field}}, else: :error
  end

  defp selection(%{"format" => "json", "fields" => fields} = config)
       when map_size(config) == 2 and is_list(fields) do
    if length(fields) in 1..@max_files and unique?(fields) and
         Enum.all?(fields, &WorkloadRequest.field?/1) do
      {:ok, {:json, Enum.sort(fields)}}
    else
      :error
    end
  end

  defp selection(_), do: :error

  defp file_mode("0444"), do: {:ok, 0o444}
  defp file_mode("0400"), do: {:ok, 0o400}
  defp file_mode(_), do: :error

  defp safe_file?(path) when is_binary(path) and byte_size(path) in 1..240 do
    String.valid?(path) and not Regex.match?(@controls, path) and
      not String.contains?(path, "\\") and
      Enum.all?(
        String.split(path, "/"),
        &(&1 not in ["", "."] and not String.starts_with?(&1, ".."))
      )
  end

  defp safe_file?(_), do: false

  defp disjoint_files?(files) do
    paths = Enum.map(files, & &1.path)
    index = MapSet.new(paths)

    MapSet.size(index) == length(paths) and
      Enum.all?(paths, fn path ->
        not Enum.any?(:binary.matches(path, "/"), fn {position, 1} ->
          MapSet.member?(index, binary_part(path, 0, position))
        end)
      end)
  end

  defp render_file(%{path: path, mode: mode, selection: selection}, value, budget) do
    with {:ok, contents} <- render_selection(selection, value, budget) do
      {:ok, %{path: path, mode: mode, contents: contents}}
    end
  end

  defp render_selection({:text, field}, value, budget), do: fetch_field(value, field, budget)

  defp render_selection({:json, fields}, value, budget) do
    with {:ok, selected} <- collect(fields, &select_field(&1, value, budget)),
         true <-
           Enum.sum(
             Enum.map(selected, fn {key, contents} ->
               byte_size(key) + byte_size(contents)
             end)
           ) <= budget,
         {:ok, encoded} <- Jason.encode_to_iodata(Jason.OrderedObject.new(selected)),
         true <- IO.iodata_length(encoded) <= budget do
      {:ok, IO.iodata_to_binary(encoded)}
    else
      _ -> {:error, :projection_invalid}
    end
  end

  defp select_field(field, value, budget) do
    with {:ok, contents} <- fetch_field(value, field, budget),
         do: {:ok, {field, contents}}
  end

  defp fetch_field(value, field, budget) do
    case Map.fetch(value, field) do
      {:ok, contents} when is_binary(contents) and byte_size(contents) <= budget ->
        if String.valid?(contents), do: {:ok, contents}, else: {:error, :projection_invalid}

      _ ->
        {:error, :projection_invalid}
    end
  end

  defp unique?(items), do: MapSet.size(MapSet.new(items)) == length(items)

  defp collect(items, fun) do
    items
    |> Enum.reduce_while({:ok, []}, fn item, {:ok, acc} ->
      case fun.(item) do
        {:ok, value} -> {:cont, {:ok, [value | acc]}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, values} -> {:ok, Enum.reverse(values)}
      error -> error
    end
  end
end
