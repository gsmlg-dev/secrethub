defmodule SecretHub.Agent.Caddy.Config do
  @moduledoc "Trusted local configuration for the separate Caddy certificate delivery service."

  alias SecretHub.Shared.HostCredentials

  defstruct [
    :socket_path,
    :directory,
    :validate_command,
    :reload_command,
    :flock_path,
    :shell_path,
    :timeout_ms,
    :certificates
  ]

  @keys ~w(socket_path directory validate_command reload_command flock_path shell_path timeout_ms certificates)
  @probe_keys ~w(server_name connect_host port ca_file client_certificate_file client_key_file
                 expect_client_certificate_required)
  @certificate_keys ~w(name entry_id additional_probes) ++ @probe_keys

  def load(path) do
    with {:ok, content} <- File.read(path), {:ok, json} <- Jason.decode(content) do
      parse(json)
    else
      _ -> {:error, :invalid_configuration}
    end
  end

  def parse(json) when is_map(json) do
    flock = Map.get(json, "flock_path", System.find_executable("flock"))
    shell = Map.get(json, "shell_path", System.find_executable("sh"))
    timeout = Map.get(json, "timeout_ms", 15_000)
    sites = json["certificates"]

    with true <- Enum.all?(Map.keys(json), &(&1 in @keys)),
         true <- absolute?(json["socket_path"]) and absolute?(json["directory"]),
         true <- command?(json["validate_command"]) and command?(json["reload_command"]),
         true <- absolute?(flock) and absolute?(shell),
         true <- is_integer(timeout) and timeout in 100..120_000,
         true <- is_list(sites) and length(sites) in 1..100,
         true <- Enum.all?(sites, &certificate?/1),
         true <- Enum.uniq_by(sites, & &1["name"]) == sites do
      {:ok,
       %__MODULE__{
         socket_path: json["socket_path"],
         directory: json["directory"],
         validate_command: json["validate_command"],
         reload_command: json["reload_command"],
         flock_path: flock,
         shell_path: shell,
         timeout_ms: timeout,
         certificates: Enum.map(sites, &certificate/1)
       }}
    else
      _ -> {:error, :invalid_configuration}
    end
  end

  def parse(_), do: {:error, :invalid_configuration}

  defp certificate?(site) when is_map(site) do
    additional = Map.get(site, "additional_probes", [])

    Enum.all?(Map.keys(site), &(&1 in @certificate_keys)) and
      is_binary(site["name"]) and
      Regex.match?(~r/\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\z/, site["name"]) and
      HostCredentials.uuid?(site["entry_id"]) and probe?(Map.take(site, @probe_keys)) and
      is_list(additional) and Enum.all?(additional, &probe?/1)
  end

  defp certificate?(_), do: false

  defp probe?(probe) when is_map(probe) do
    Enum.all?(Map.keys(probe), &(&1 in @probe_keys)) and
      hostname?(probe["server_name"]) and hostname?(probe["connect_host"]) and
      port?(probe["port"]) and probe_files?(probe) and valid_client_auth_expectation?(probe)
  end

  defp probe?(_), do: false

  defp port?(port), do: is_integer(port) and port in 1..65_535

  defp probe_files?(site) do
    Enum.all?(
      ~w(ca_file client_certificate_file client_key_file),
      &(is_nil(site[&1]) or absolute?(site[&1]))
    ) and is_nil(site["client_certificate_file"]) == is_nil(site["client_key_file"])
  end

  defp valid_client_auth_expectation?(probe) do
    required = Map.get(probe, "expect_client_certificate_required", false)
    is_boolean(required) and (not required or is_nil(probe["client_certificate_file"]))
  end

  defp certificate(site) do
    Map.merge(probe(site), %{
      name: site["name"],
      entry_id: site["entry_id"],
      additional_probes: Enum.map(Map.get(site, "additional_probes", []), &probe/1)
    })
  end

  defp probe(site) do
    %{
      server_name: site["server_name"],
      connect_host: site["connect_host"],
      port: site["port"],
      ca_file: site["ca_file"],
      client_certificate_file: site["client_certificate_file"],
      client_key_file: site["client_key_file"],
      expect_client_certificate_required:
        Map.get(site, "expect_client_certificate_required", false)
    }
  end

  defp hostname?(value),
    do:
      is_binary(value) and byte_size(value) in 1..253 and
        Regex.match?(~r/\A[a-zA-Z0-9:.\-]+\z/, value)

  defp absolute?(path),
    do: is_binary(path) and Path.type(path) == :absolute and not String.contains?(path, <<0>>)

  defp command?([executable | args]),
    do:
      absolute?(executable) and
        Enum.all?(args, &(is_binary(&1) and not String.contains?(&1, <<0>>)))

  defp command?(_), do: false
end
