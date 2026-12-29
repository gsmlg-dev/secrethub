defmodule SecretHub.Agent.IdentityStore do
  @moduledoc """
  Persists and loads trusted Agent runtime identity material.
  """

  alias SecretHub.Agent.{CertificateRenewal, TLSIdentity}
  alias SecretHub.Shared.Schemas.Certificate

  @renewal_file "agent-certificate-renewal.json"
  @rejected_renewal_retry_seconds 300

  @derive {Inspect, except: [:private_key_pem]}
  defstruct [
    :agent_id,
    :certificate_pem,
    :private_key_pem,
    :ca_chain_pem,
    :connect_info,
    :identity
  ]

  @type t :: %__MODULE__{
          agent_id: binary(),
          certificate_pem: binary(),
          private_key_pem: binary(),
          ca_chain_pem: binary(),
          connect_info: map(),
          identity: map()
        }

  @trusted_files %{
    certificate_pem: {"agent-cert.pem", 0o644},
    private_key_pem: {"agent-key.pem", 0o600},
    ca_chain_pem: {"ca-chain.pem", 0o644},
    connect_info: {"connect-info.json", 0o644},
    identity: {"identity.json", 0o644}
  }

  @doc """
  Initializes trusted runtime material or refreshes metadata for the same identity.
  Only a confirmed renewal may replace an existing certificate and key.
  """
  @spec write(Path.t(), map()) :: :ok | {:error, term()}
  def write(state_dir, material) when is_map(material) do
    locked(state_dir, fn ->
      case do_load(state_dir) do
        {:ok, current} ->
          keys = [:agent_id, :certificate_pem, :private_key_pem, :ca_chain_pem, :connect_info]

          if Enum.all?(keys, &(Map.fetch!(current, &1) == fetch_value(material, &1))) and
               File.lstat(Path.join(state_dir, @renewal_file)) == {:error, :enoent} do
            do_write(state_dir, material)
          else
            {:error, :identity_already_exists}
          end

        {:error, :missing_trusted_material} ->
          do_write(state_dir, material)

        {:error, _} = error ->
          error
      end
    end)
  end

  @doc false
  def require_fresh(state_dir) do
    case ensure_trusted_files(state_dir) do
      {:error, :missing_trusted_material} -> :ok
      :ok -> {:error, :identity_already_exists}
      {:error, _} = error -> error
    end
  end

  @doc false
  def write_enrollment(state_dir, pending, material) do
    locked(state_dir, fn ->
      # Enrollment may have spent minutes waiting for approval. Check again
      # under the writer lock, then persist the recovery marker before the key.
      with :ok <- require_fresh(state_dir),
           {:ok, encoded} <- encode_json(:pending, pending),
           :ok <- File.mkdir_p(state_dir),
           :ok <- File.chmod(state_dir, 0o700),
           :ok <- atomic_write(state_dir, "pending.json", encoded, 0o600) do
        do_write(state_dir, material)
      end
    end)
  end

  defp do_write(state_dir, material) do
    with {:ok, material} <- preserve_auth_floor(state_dir, material),
         {:ok, values} <- trusted_material(material),
         :ok <- File.mkdir_p(state_dir),
         :ok <- File.chmod(state_dir, 0o700),
         :ok <- write_text(state_dir, :certificate_pem, values.certificate_pem),
         :ok <- write_text(state_dir, :private_key_pem, values.private_key_pem),
         :ok <- write_text(state_dir, :ca_chain_pem, values.ca_chain_pem),
         :ok <- write_text(state_dir, :connect_info, values.encoded_connect_info) do
      atomic_identity_write(state_dir, values.encoded_identity)
    end
  end

  @doc """
  Loads trusted runtime material from the Agent state directory.
  """
  @spec load(Path.t()) :: {:ok, t()} | {:error, :missing_trusted_material | term()}
  def load(state_dir) do
    load(state_dir, &sync_directory/1)
  end

  @doc false
  def load(state_dir, ensure_durable) do
    locked(state_dir, fn -> do_load(state_dir, ensure_durable) end)
  end

  defp do_load(state_dir, ensure_durable \\ &sync_directory/1) do
    with {:ok, material} <- load_original(state_dir),
         {:ok, journal} <- read_renewal(state_dir),
         :ok <- ensure_renewal_durable(state_dir, journal, ensure_durable) do
      apply_renewal(material, journal)
    end
  end

  # A writer may have been interrupted after the rename but before fsync.
  # Both the CSR's key and the staged leaf must survive the next Core action.
  defp ensure_renewal_durable(_dir, nil, _sync), do: :ok
  defp ensure_renewal_durable(dir, _journal, sync), do: sync.(dir)

  defp load_original(state_dir) do
    with :ok <- ensure_trusted_files(state_dir),
         :ok <- ensure_secure_permissions(state_dir),
         {:ok, certificate_pem} <- read_text(state_dir, :certificate_pem),
         {:ok, private_key_pem} <- read_text(state_dir, :private_key_pem),
         {:ok, ca_chain_pem} <- read_text(state_dir, :ca_chain_pem),
         {:ok, connect_info} when is_map(connect_info) <- read_json(state_dir, :connect_info),
         {:ok, identity} <- read_json(state_dir, :identity),
         {:ok, agent_id} <- fetch_agent_id(identity),
         :ok <- validate_auth_floor(identity) do
      {:ok,
       %__MODULE__{
         agent_id: agent_id,
         certificate_pem: certificate_pem,
         private_key_pem: private_key_pem,
         ca_chain_pem: ca_chain_pem,
         connect_info: connect_info,
         identity: identity
       }}
    else
      {:ok, _invalid_connect_info} -> {:error, :invalid_trusted_material}
      {:error, _} = error -> error
    end
  end

  @doc """
  Deletes trusted runtime material from the Agent state directory.
  """
  @spec delete_trusted_material(Path.t()) :: :ok | {:error, term()}
  def delete_trusted_material(state_dir) do
    locked(state_dir, fn -> delete_material_files(state_dir) end)
  end

  defp delete_material_files(state_dir) do
    files = [@renewal_file | Enum.map(@trusted_files, fn {_key, {file, _mode}} -> file end)]

    Enum.reduce_while(files, :ok, fn file, :ok ->
      path = Path.join(state_dir, file)

      case File.rm(path) do
        :ok -> {:cont, :ok}
        {:error, :enoent} -> {:cont, :ok}
        {:error, reason} -> {:halt, {:error, {:delete_failed, path, reason}}}
      end
    end)
  end

  @doc false
  def begin_renewal(state_dir, %__MODULE__{} = current, generate) do
    locked(state_dir, fn ->
      with {:ok, %{certificate_pem: certificate}} when certificate == current.certificate_pem <-
             do_load(state_dir),
           {:ok, journal} <- read_renewal(state_dir) do
        begin_renewal(state_dir, current, journal, generate)
      else
        {:ok, _} -> {:error, :stale_certificate}
        {:error, _} = error -> error
      end
    end)
  end

  defp begin_renewal(state_dir, current, nil, generate) do
    with {:ok, %TLSIdentity{} = request} <- generate.() do
      journal = %{
        "agent_id" => current.agent_id,
        "previous_fingerprint" => Certificate.fingerprint_from_pem(current.certificate_pem),
        "csr_pem" => request.csr_pem,
        "private_key_pem" => request.private_key_pem
      }

      with :ok <- write_renewal(state_dir, journal), do: {:ok, request}
    end
  end

  defp begin_renewal(_dir, _current, %{"csr_pem" => csr, "private_key_pem" => key}, _generate),
    do: {:ok, %TLSIdentity{csr_pem: csr, private_key_pem: key}}

  @doc false
  def save_renewal(state_dir, %__MODULE__{} = current, csr_pem, certificate, metadata) do
    locked(state_dir, fn ->
      with {:ok, %{certificate_pem: previous}} when previous == current.certificate_pem <-
             do_load(state_dir),
           {:ok, %{"csr_pem" => ^csr_pem} = journal} <- read_renewal(state_dir),
           :ok <- retry_replacement(journal, certificate),
           staged =
             journal
             |> Map.drop(["rejected_fingerprint", "retry_after"])
             |> Map.merge(%{"certificate_pem" => certificate, "metadata" => metadata}),
           :ok <- write_renewal(state_dir, staged) do
        do_load(state_dir)
      else
        {:ok, _} -> {:error, :stale_certificate}
        {:error, _} = error -> error
      end
    end)
  end

  @doc false
  def renewal_candidate?(state_dir, certificate_pem) do
    match?({:ok, %{"certificate_pem" => ^certificate_pem}}, read_renewal(state_dir))
  end

  @doc false
  def confirm_renewal(state_dir, certificate_pem) do
    locked(state_dir, fn ->
      case read_renewal(state_dir) do
        {:ok, %{"certificate_pem" => ^certificate_pem, "previous_fingerprint" => previous}} ->
          compact_renewal(state_dir, previous)

        {:ok, _} ->
          :ok

        {:error, _} = error ->
          error
      end
    end)
  end

  @doc false
  def previous_for_renewal(state_dir, candidate) do
    locked(state_dir, fn ->
      with {:ok, original, _journal} <- find_previous_for_renewal(state_dir, candidate) do
        {:ok, original}
      end
    end)
  end

  @doc false
  def defer_renewal(state_dir, accepted_original, candidate) do
    locked(state_dir, fn ->
      with {:ok, %{certificate_pem: ^accepted_original}, journal} <-
             find_previous_for_renewal(state_dir, candidate) do
        request =
          journal
          |> Map.drop(["certificate_pem", "metadata"])
          |> Map.merge(%{
            "rejected_fingerprint" => Certificate.fingerprint_from_pem(candidate),
            "retry_after" => System.system_time(:second) + @rejected_renewal_retry_seconds
          })

        write_renewal(state_dir, request)
      else
        {:ok, _, _} -> {:error, :stale_certificate}
        {:error, _} = error -> error
      end
    end)
  end

  defp retry_replacement(
         %{"rejected_fingerprint" => fingerprint, "retry_after" => retry_after},
         candidate
       )
       when is_integer(retry_after) do
    if System.system_time(:second) < retry_after and
         Certificate.fingerprint_from_pem(candidate) == fingerprint do
      {:error, :replacement_recently_rejected}
    else
      :ok
    end
  end

  defp retry_replacement(_journal, _candidate), do: :ok

  defp find_previous_for_renewal(state_dir, candidate) do
    with {:ok, original} <- load_original(state_dir),
         {:ok, %{"certificate_pem" => ^candidate, "previous_fingerprint" => previous} = journal} <-
           read_renewal(state_dir),
         true <- original.agent_id == journal["agent_id"],
         true <- Certificate.fingerprint_from_pem(original.certificate_pem) == previous do
      {:ok, original, journal}
    else
      _ -> {:error, :previous_certificate_unavailable}
    end
  end

  defp compact_renewal(state_dir, previous) do
    with {:ok, material} <- do_load(state_dir),
         :ok <- atomic_write(state_dir, "agent-cert.pem", material.certificate_pem, 0o644),
         :ok <- atomic_write(state_dir, "agent-key.pem", material.private_key_pem, 0o600),
         {:ok, encoded} <- Jason.encode(material.identity),
         :ok <- atomic_identity_write(state_dir, encoded),
         :ok <- File.rm(Path.join(state_dir, @renewal_file)),
         :ok <- sync_directory(state_dir) do
      CertificateRenewal.clear_trigger(state_dir, previous)
    end
  end

  defp read_renewal(state_dir) do
    path = Path.join(state_dir, @renewal_file)

    case File.lstat(path) do
      {:ok, %{type: :regular, mode: mode, size: size}}
      when Bitwise.band(mode, 0o777) == 0o600 and size in 1..65_536 ->
        with {:ok, data} <- File.read(path),
             {:ok, journal} <- Jason.decode(data),
             true <- valid_renewal_record?(journal) do
          {:ok, journal}
        else
          _ -> {:error, :invalid_certificate_renewal_state}
        end

      {:error, :enoent} ->
        {:ok, nil}

      _ ->
        {:error, :invalid_certificate_renewal_state}
    end
  end

  defp valid_renewal_record?(
         %{
           "agent_id" => id,
           "previous_fingerprint" => previous,
           "csr_pem" => csr,
           "private_key_pem" => key
         } = journal
       )
       when is_binary(id) and is_binary(previous) and is_binary(csr) and is_binary(key) do
    with {:ok, request} <- X509.CSR.from_pem(csr),
         {:ok, private_key} <- X509.PrivateKey.from_pem(key),
         true <- X509.CSR.valid?(request),
         true <- X509.CSR.subject(request) |> X509.RDNSequence.get_attr("CN") == [id],
         public_key = X509.PublicKey.derive(private_key),
         true <- X509.CSR.public_key(request) == public_key do
      valid_renewal_candidate?(journal, public_key)
    else
      _ -> false
    end
  rescue
    _ -> false
  end

  defp valid_renewal_record?(_), do: false

  # The journal may update certificate metadata only. Never merge an Agent
  # identifier or a lower UDS authentication floor from a staged record.
  defp valid_renewal_candidate?(%{"certificate_pem" => pem, "metadata" => metadata}, key)
       when is_binary(pem) and is_map(metadata) do
    with {:ok, certificate} <- X509.Certificate.from_pem(pem),
         true <- X509.Certificate.public_key(certificate) == key,
         {:ok, parsed} <- Certificate.from_pem(pem) do
      metadata == CertificateRenewal.metadata(parsed)
    else
      _ -> false
    end
  end

  defp valid_renewal_candidate?(journal, _key),
    do: not Map.has_key?(journal, "certificate_pem") and not Map.has_key?(journal, "metadata")

  defp apply_renewal(material, nil), do: {:ok, material}

  defp apply_renewal(material, journal) do
    current = Certificate.fingerprint_from_pem(material.certificate_pem)
    replacement = Map.get(journal, "certificate_pem")

    if journal["agent_id"] == material.agent_id and
         (journal["previous_fingerprint"] == current or
            (is_binary(replacement) and material.certificate_pem == replacement)) do
      case journal do
        %{"certificate_pem" => pem, "private_key_pem" => key, "metadata" => metadata} ->
          {:ok,
           %{
             material
             | certificate_pem: pem,
               private_key_pem: key,
               identity: Map.merge(material.identity, metadata)
           }}

        _ ->
          {:ok, material}
      end
    else
      {:error, :invalid_certificate_renewal_state}
    end
  end

  defp write_renewal(state_dir, journal) do
    with {:ok, encoded} <- Jason.encode(journal) do
      atomic_write(state_dir, @renewal_file, encoded, 0o600)
    end
  end

  def persist_minimum_uds_auth_version(state_dir, floor) when floor in [1, 2] do
    locked(state_dir, fn ->
      with {:ok, _material} <- do_load(state_dir),
           {:ok, identity} <- read_json(state_dir, :identity),
           current = Map.get(identity, "minimum_uds_auth_version", 1),
           next = max(current, floor),
           {:ok, encoded} <- Jason.encode(Map.put(identity, "minimum_uds_auth_version", next)),
           :ok <- atomic_identity_write(state_dir, encoded) do
        {:ok, next}
      end
    end)
  end

  def persist_minimum_uds_auth_version(_, _), do: {:error, :invalid_auth_floor}

  defp locked(state_dir, fun),
    do: :global.trans({{__MODULE__, Path.expand(state_dir)}, self()}, fun)

  defp preserve_auth_floor(state_dir, material) do
    case read_json(state_dir, :identity) do
      {:ok, identity} ->
        with :ok <- validate_auth_floor(identity),
             {:ok, incoming} <- fetch_map(material, :identity),
             :ok <- validate_auth_floor(incoming) do
          merge_auth_floor(material, identity, incoming)
        end

      {:error, :enoent} ->
        {:ok, material}

      _ ->
        {:error, :invalid_trusted_material}
    end
  end

  defp merge_auth_floor(material, identity, incoming) do
    if Map.has_key?(identity, "minimum_uds_auth_version") do
      floor =
        max(
          identity["minimum_uds_auth_version"],
          Map.get(incoming, "minimum_uds_auth_version", 1)
        )

      {:ok, Map.put(material, :identity, Map.put(incoming, "minimum_uds_auth_version", floor))}
    else
      {:ok, material}
    end
  end

  defp validate_auth_floor(identity) when is_map(identity) do
    if Map.get(identity, "minimum_uds_auth_version", 1) in [1, 2],
      do: :ok,
      else: {:error, :invalid_auth_floor}
  end

  defp validate_auth_floor(_), do: {:error, :invalid_auth_floor}

  defp atomic_identity_write(state_dir, encoded) do
    atomic_write(state_dir, "identity.json", encoded, 0o644)
  end

  defp atomic_write(state_dir, filename, contents, mode) do
    path = Path.join(state_dir, filename)
    temporary = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12), padding: false)

    try do
      with {:ok, fd} <- :file.open(to_charlist(temporary), [:write, :binary, :raw, :exclusive]) do
        result =
          try do
            with :ok <- File.chmod(temporary, mode),
                 :ok <- :file.write(fd, contents) do
              :file.sync(fd)
            end
          after
            :file.close(fd)
          end

        with :ok <- result,
             :ok <- File.rename(temporary, path) do
          sync_directory(state_dir)
        end
      end
    after
      File.rm(temporary)
    end
  end

  defp sync_directory(state_dir) do
    with {:ok, directory} <- :file.open(to_charlist(state_dir), [:read, :raw, :directory]) do
      try do
        :file.sync(directory)
      after
        :file.close(directory)
      end
    end
  end

  defp trusted_material(material) do
    with {:ok, agent_id} <- fetch_binary(material, :agent_id),
         {:ok, certificate_pem} <- fetch_binary(material, :certificate_pem),
         {:ok, private_key_pem} <- fetch_binary(material, :private_key_pem),
         {:ok, ca_chain_pem} <- fetch_binary(material, :ca_chain_pem),
         {:ok, connect_info} <- fetch_map(material, :connect_info),
         {:ok, identity} <- fetch_map(material, :identity),
         identity <- Map.put_new(identity, "agent_id", agent_id),
         {:ok, encoded_connect_info} <- encode_json(:connect_info, connect_info),
         {:ok, encoded_identity} <- encode_json(:identity, identity) do
      {:ok,
       %{
         certificate_pem: certificate_pem,
         private_key_pem: private_key_pem,
         ca_chain_pem: ca_chain_pem,
         encoded_connect_info: encoded_connect_info,
         encoded_identity: encoded_identity
       }}
    end
  end

  defp fetch_binary(material, key) do
    case fetch_value(material, key) do
      value when is_binary(value) and value != "" -> {:ok, value}
      value when is_nil(value) or value == "" -> {:error, :missing_trusted_material}
      _invalid -> {:error, :invalid_trusted_material}
    end
  end

  defp fetch_map(material, key) do
    case fetch_value(material, key) do
      value when is_map(value) -> {:ok, value}
      nil -> {:error, :missing_trusted_material}
      _invalid -> {:error, :invalid_trusted_material}
    end
  end

  defp fetch_value(material, key) do
    case Map.fetch(material, key) do
      {:ok, value} -> value
      :error -> Map.get(material, Atom.to_string(key))
    end
  end

  defp encode_json(field, value) do
    case Jason.encode(value) do
      {:ok, encoded} -> {:ok, encoded}
      {:error, _reason} -> {:error, {:invalid_json, field}}
    end
  rescue
    _error -> {:error, {:invalid_json, field}}
  end

  defp fetch_agent_id(%{"agent_id" => agent_id}) when is_binary(agent_id) and agent_id != "" do
    {:ok, agent_id}
  end

  defp fetch_agent_id(%{agent_id: agent_id}) when is_binary(agent_id) and agent_id != "" do
    {:ok, agent_id}
  end

  defp fetch_agent_id(_identity), do: {:error, :invalid_trusted_material}

  defp ensure_trusted_files(state_dir) do
    files =
      Enum.map(@trusted_files, fn {_key, {name, _}} -> File.lstat(Path.join(state_dir, name)) end)

    cond do
      Enum.all?(
        files,
        &match?({:ok, %{type: :regular, size: size}} when size in 1..1_048_576, &1)
      ) ->
        :ok

      Enum.all?(files, &(&1 == {:error, :enoent})) and
          Enum.all?([@renewal_file, "pending.json", "renew-certificate"], fn name ->
            File.lstat(Path.join(state_dir, name)) == {:error, :enoent}
          end) ->
        {:error, :missing_trusted_material}

      true ->
        {:error, :invalid_trusted_material}
    end
  end

  defp ensure_secure_permissions(state_dir) do
    with :ok <- verify_owner_only_mode(state_dir, 0o700, :state_dir) do
      {private_key_file, _mode} = Map.fetch!(@trusted_files, :private_key_pem)
      verify_owner_only_mode(Path.join(state_dir, private_key_file), 0o600, :private_key_pem)
    end
  end

  defp verify_owner_only_mode(path, expected_mode, key) do
    case File.stat(path) do
      {:ok, %{mode: mode}} ->
        actual_mode = Bitwise.band(mode, 0o777)

        if actual_mode == expected_mode do
          :ok
        else
          {:error, {:insecure_permissions, key}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp write_text(state_dir, key, value) do
    {file, mode} = Map.fetch!(@trusted_files, key)
    atomic_write(state_dir, file, value, mode)
  end

  defp read_text(state_dir, key) do
    {file, _mode} = Map.fetch!(@trusted_files, key)
    File.read(Path.join(state_dir, file))
  end

  defp read_json(state_dir, key) do
    with {:ok, body} <- read_text(state_dir, key) do
      case Jason.decode(body) do
        {:ok, decoded} -> {:ok, decoded}
        {:error, _} -> {:error, :invalid_trusted_material}
      end
    end
  end
end
