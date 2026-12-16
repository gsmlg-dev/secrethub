defmodule SecretHub.Agent.Caddy.Delivery do
  @moduledoc """
  Publishes an entire configured certificate batch, then verifies Caddy adoption.

  `prepare/1` validates disk material before Caddy starts and never claims adoption.
  `sync/1` checks the served leaf DER fingerprints over verified TLS and reloads
  the fixed configuration on rotation or drift. Failed adoption restores the previous batch.
  A kernel flock serializes independent CLI invocations through rollback.
  """

  alias SecretHub.Agent.Caddy.{Command, Config, Lock, Material, Source}
  alias SecretHub.Agent.PKI.AtomicStore

  def prepare(%Config{} = config), do: locked(config, fn -> deliver(config, :prepare) end)
  def sync(%Config{} = config), do: locked(config, fn -> deliver(config, :sync) end)

  def verify_current(%Config{} = config) do
    locked(config, fn ->
      with {:ok, batch} <- current_batch(config), :ok <- probe_batch(config, batch) do
        {:ok, result(:adopted, batch)}
      end
    end)
  end

  defp locked(config, fun) do
    case secure_directory(config.directory) do
      :ok -> Lock.with_lock(config, fun)
      _ -> {:error, :storage_failed}
    end
  end

  defp deliver(config, mode) do
    case fetch_batch(config) do
      {:ok, batch} -> publish(config, batch, mode)
      {:error, :source_unavailable} when mode == :prepare -> reuse(config)
      {:error, _} = error -> error
    end
  end

  defp fetch_batch(config) do
    results =
      Enum.map(config.certificates, fn site ->
        with {:ok, pem} <- Source.fetch(config, site.entry_id),
             {:ok, material} <- validate_material(pem, site) do
          {:ok, {site.name, material}}
        end
      end)

    errors = for {:error, reason} <- results, do: reason

    cond do
      :source_denied in errors ->
        {:error, :source_denied}

      Enum.any?(errors, &(&1 != :source_unavailable)) ->
        {:error, Enum.find(errors, &(&1 != :source_unavailable))}

      errors != [] ->
        {:error, :source_unavailable}

      true ->
        {:ok, Map.new(results, fn {:ok, item} -> item end)}
    end
  end

  defp reuse(config) do
    with {:ok, batch} <- current_batch(config),
         :ok <- validate(config) do
      {:ok, result(:prepared_existing, batch)}
    end
  end

  defp publish(config, batch, mode) do
    with {:ok, previous} <- current_target(config) do
      case current_batch(config) do
        {:ok, ^batch} when mode == :sync -> verify_or_reload(config, batch, previous)
        {:ok, ^batch} -> finish(config, batch, mode, previous)
        _ -> publish_new(config, batch, mode, previous)
      end
    end
  end

  # A previous prepare may have published files that the listener has yet to load.
  # Avoid a forced reload (and dropped upgraded connections) on a healthy timer tick.
  defp verify_or_reload(config, batch, previous) do
    with :ok <- validate(config) do
      case probe_batch(config, batch) do
        :ok -> {:ok, result(:adopted, batch)}
        {:error, :probe_failed} -> adopt(config, batch, previous)
      end
    end
  end

  defp publish_new(config, batch, mode, previous) do
    with {:ok, target} <- stage(config, batch) do
      case switch(config, target) do
        :ok ->
          finish(config, batch, mode, previous)

        _ ->
          restore(config, previous)
          {:error, :storage_failed}
      end
    end
  end

  defp finish(config, batch, mode, previous) do
    case validate(config) do
      :ok when mode == :prepare ->
        {:ok, result(:prepared, batch)}

      :ok ->
        adopt(config, batch, previous)

      {:error, _} ->
        case restore(config, previous) do
          :ok -> {:error, :validation_failed}
          _ -> {:error, {:validation_failed, :rollback_failed}}
        end
    end
  end

  defp adopt(config, batch, previous) do
    with :ok <- reload(config), :ok <- probe_batch(config, batch) do
      {:ok, result(:adopted, batch)}
    else
      {:error, reason} ->
        rollback = rollback(config, previous)
        {:error, {:adoption_failed, reason, rollback}}
    end
  end

  defp rollback(config, previous) when is_binary(previous) do
    with :ok <- restore(config, previous),
         {:ok, batch} <- current_batch(config),
         :ok <- validate(config),
         :ok <- reload(config),
         :ok <- probe_batch(config, batch) do
      :rolled_back
    else
      _ -> :rollback_failed
    end
  end

  defp rollback(config, nil) do
    restore(config, nil)
    :no_previous_generation
  end

  defp validate(config) do
    case Command.run(config.validate_command, config.timeout_ms) do
      :ok -> :ok
      _ -> {:error, :validation_failed}
    end
  end

  defp reload(config) do
    case Command.run(config.reload_command, config.timeout_ms) do
      :ok -> :ok
      _ -> {:error, :reload_failed}
    end
  end

  defp stage(config, batch) do
    id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
    generations = Path.join(config.directory, "generations")
    directory = Path.join(generations, id)

    with :ok <- secure_directory(generations),
         :ok <- secure_directory(directory),
         :ok <- write_batch(directory, batch),
         :ok <- write_file(Path.join(directory, "manifest.json"), Jason.encode!(manifest(batch))),
         :ok <- fsync(directory),
         :ok <- fsync(generations) do
      {:ok, "generations/" <> id}
    else
      _ ->
        File.rm_rf(directory)
        {:error, :storage_failed}
    end
  end

  defp write_batch(directory, batch) do
    Enum.reduce_while(batch, :ok, fn {name, material}, :ok ->
      path = Path.join(directory, name)

      with :ok <- secure_directory(path),
           :ok <- write_file(Path.join(path, "fullchain.pem"), material.fullchain),
           :ok <- write_file(Path.join(path, "key.pem"), material.key),
           :ok <- fsync(path) do
        {:cont, :ok}
      else
        _ -> {:halt, {:error, :storage_failed}}
      end
    end)
  end

  defp write_file(path, bytes) do
    with {:ok, file} <- :file.open(String.to_charlist(path), [:write, :binary, :raw, :exclusive]) do
      try do
        with :ok <- File.chmod(path, 0o600), :ok <- :file.write(file, bytes), do: :file.sync(file)
      after
        :file.close(file)
      end
    end
  end

  defp switch(config, target) do
    temporary =
      Path.join(config.directory, ".current-" <> Base.encode16(:crypto.strong_rand_bytes(8)))

    try do
      with :ok <- File.ln_s(target, temporary),
           :ok <- File.rename(temporary, Path.join(config.directory, "current")) do
        fsync(config.directory)
      end
    after
      File.rm(temporary)
    end
  end

  defp restore(config, nil) do
    case File.rm(Path.join(config.directory, "current")) do
      :ok -> fsync(config.directory)
      {:error, :enoent} -> :ok
      other -> other
    end
  end

  defp restore(config, target), do: switch(config, target)

  defp current_target(config) do
    case File.read_link(Path.join(config.directory, "current")) do
      {:ok, target} ->
        if Regex.match?(~r/\Agenerations\/[a-f0-9]{32}\z/, target),
          do: {:ok, target},
          else: {:error, :invalid_current_generation}

      {:error, :enoent} ->
        {:ok, nil}

      _ ->
        {:error, :invalid_current_generation}
    end
  end

  defp current_batch(config) do
    with {:ok, target} when is_binary(target) <- current_target(config),
         path <- Path.join(config.directory, target),
         :ok <- genuine_directory(Path.dirname(path)),
         :ok <- genuine_directory(path),
         {:ok, bytes} <- read_regular(Path.join(path, "manifest.json")),
         {:ok, manifest} when is_map(manifest) <- Jason.decode(bytes),
         {:ok, batch} <- read_batch(config, path),
         true <- manifest(batch) == manifest do
      {:ok, batch}
    else
      _ -> {:error, :invalid_current_generation}
    end
  end

  defp read_batch(config, directory) do
    Enum.reduce_while(config.certificates, {:ok, %{}}, fn site, {:ok, batch} ->
      path = Path.join(directory, site.name)

      with :ok <- genuine_directory(path),
           {:ok, fullchain} <- read_regular(Path.join(path, "fullchain.pem")),
           {:ok, key} <- read_regular(Path.join(path, "key.pem")),
           {:ok, material} <- validate_material(fullchain <> key, site) do
        {:cont, {:ok, Map.put(batch, site.name, material)}}
      else
        _ -> {:halt, {:error, :invalid_current_generation}}
      end
    end)
  end

  defp validate_material(pem, site) do
    server_names = [site | site.additional_probes] |> Enum.map(& &1.server_name) |> Enum.uniq()

    with {:ok, material} <- Material.validate(pem, server_names) do
      {:ok, Map.merge(material, %{entry_id: site.entry_id, server_name: site.server_name})}
    end
  end

  defp read_regular(path) do
    with {:ok, %File.Stat{type: :regular, size: size}} when size <= 65_536 <- File.lstat(path),
         {:ok, bytes} <- File.read(path) do
      {:ok, bytes}
    else
      _ -> {:error, :invalid_current_generation}
    end
  end

  defp genuine_directory(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :directory}} -> :ok
      _ -> {:error, :invalid_current_generation}
    end
  end

  defp secure_directory(path) do
    with :ok <- AtomicStore.ensure_secure_directory(path), do: File.chmod(path, 0o700)
  end

  defp fsync(path) do
    with {:ok, file} <- :file.open(to_charlist(path), [:read, :raw, :directory]) do
      try do
        :file.sync(file)
      after
        :file.close(file)
      end
    end
  end

  defp manifest(batch) do
    Map.new(batch, fn {name, material} ->
      {name,
       %{
         "entry_id" => material.entry_id,
         "server_name" => material.server_name,
         "fingerprint" => material.fingerprint
       }}
    end)
  end

  defp result(status, batch),
    do: %{
      status: status,
      fingerprints: Map.new(batch, fn {name, material} -> {name, material.fingerprint} end)
    }

  defp probe_batch(config, batch) do
    case Application.ensure_all_started(:ssl) do
      {:ok, _} ->
        Enum.reduce_while(config.certificates, :ok, fn site, :ok ->
          probe_site(config, batch, site)
        end)

      _ ->
        {:error, :probe_failed}
    end
  end

  defp probe_site(config, batch, site) do
    deadline = System.monotonic_time(:millisecond) + config.timeout_ms
    fingerprint = batch[site.name].fingerprint

    if Enum.all?([site | site.additional_probes], &(probe(&1, fingerprint, deadline) == :ok)) do
      {:cont, :ok}
    else
      {:halt, {:error, :probe_failed}}
    end
  end

  defp probe(site, expected, deadline) do
    if remaining_ms(deadline) == 0 do
      {:error, :probe_failed}
    else
      case probe_once(site, expected, deadline) do
        :ok ->
          :ok

        _ ->
          Process.sleep(min(remaining_ms(deadline), 50))
          probe(site, expected, deadline)
      end
    end
  end

  defp remaining_ms(deadline), do: max(deadline - System.monotonic_time(:millisecond), 0)

  defp probe_once(site, expected, deadline) do
    options = [
      verify: :verify_peer,
      active: false,
      mode: :binary,
      alpn_advertised_protocols: ["http/1.1"],
      server_name_indication: to_charlist(site.server_name),
      customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
    ]

    options =
      if site.expect_client_certificate_required,
        do: Keyword.put(options, :versions, [:"tlsv1.3"]),
        else: options

    trust =
      if site.ca_file,
        do: [cacertfile: to_charlist(site.ca_file)],
        else: [cacerts: :public_key.cacerts_get()]

    identity =
      if site.client_certificate_file,
        do: [
          certfile: to_charlist(site.client_certificate_file),
          keyfile: to_charlist(site.client_key_file)
        ],
        else: []

    case :ssl.connect(
           to_charlist(site.connect_host),
           site.port,
           options ++ trust ++ identity,
           min(remaining_ms(deadline), 1_000)
         ) do
      {:ok, socket} ->
        try do
          with {:ok, der} <- :ssl.peercert(socket),
               true <- Material.fingerprint(der) == expected,
               :ok <-
                 :ssl.send(
                   socket,
                   "HEAD / HTTP/1.1\r\nHost: #{site.server_name}\r\nConnection: close\r\n\r\n"
                 ) do
            # TLS 1.3 can expose the verified server leaf before the server's
            # client-auth decision arrives. Check the response on this socket.
            # A cold upstream can take several seconds to answer HEAD. Reconnecting
            # after one second can cancel that same upstream request on every retry.
            :ssl.recv(socket, 0, remaining_ms(deadline))
            |> probe_response(site.expect_client_certificate_required)
          else
            _ -> {:error, :probe_failed}
          end
        after
          :ssl.close(socket)
        end

      _ ->
        {:error, :probe_failed}
    end
  rescue
    _ -> {:error, :probe_failed}
  end

  defp probe_response({:error, {:tls_alert, {:certificate_required, _}}}, true), do: :ok

  defp probe_response({:ok, <<"HTTP/1.", minor, " ", _::binary>>}, false) when minor in [?0, ?1],
    do: :ok

  defp probe_response(_, _), do: {:error, :probe_failed}
end
