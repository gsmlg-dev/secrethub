defmodule SecretHub.Agent.Caddy.DeliveryTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.Caddy.{CLI, Config, Delivery}
  import ExUnit.CaptureIO
  import ExUnit.CaptureLog
  alias X509.Certificate.{Extension, Validity}

  @moduletag :tmp_dir
  @caddy System.get_env("SECRETHUB_TEST_CADDY") || System.find_executable("caddy")
  @entry "00000000-0000-4000-8000-000000000001"

  setup %{tmp_dir: dir} do
    key = X509.PrivateKey.new_ec(:secp256r1)
    root = X509.Certificate.self_signed(key, "/CN=Delivery test CA", template: :root_ca)
    ca_file = Path.join(dir, "ca.pem")
    File.write!(ca_file, X509.Certificate.to_pem(root))

    socket_path =
      Path.join(System.tmp_dir!(), "sh-caddy-#{System.unique_integer([:positive])}.sock")

    on_exit(fn -> File.rm(socket_path) end)

    json = %{
      "socket_path" => socket_path,
      "directory" => Path.join(dir, "certificates"),
      "validate_command" => [System.find_executable("true")],
      "reload_command" => [System.find_executable("true")],
      "timeout_ms" => 2_000,
      "certificates" => [
        %{
          "name" => "site",
          "entry_id" => @entry,
          "server_name" => "localhost",
          "connect_host" => "127.0.0.1",
          "port" => 443,
          "ca_file" => ca_file
        }
      ]
    }

    %{json: json, dir: dir, root_key: key, root: root}
  end

  test "configuration rejects traversal, relative commands and duplicate names", ctx do
    assert {:ok, config} = Config.parse(ctx.json)
    assert config.directory == ctx.json["directory"]

    assert {:error, :invalid_configuration} =
             Config.parse(%{ctx.json | "reload_command" => ["sh"]})

    [site] = ctx.json["certificates"]

    assert {:error, :invalid_configuration} =
             Config.parse(%{ctx.json | "certificates" => [%{site | "name" => "../site"}]})

    assert {:error, :invalid_configuration} =
             Config.parse(%{ctx.json | "certificates" => [site, site]})
  end

  test "prepare fetches by binding ID and publishes private coherent files", ctx do
    pem = material(ctx)

    server =
      source(ctx.json["socket_path"], fn params ->
        assert params == %{"entry_id" => @entry}
        {:ok, pem}
      end)

    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(ctx.json)

    assert {:ok, %{status: :prepared, fingerprints: %{"site" => fingerprint}}} =
             Delivery.prepare(config)

    current = Path.join(config.directory, "current/site")

    assert File.read!(Path.join(current, "fullchain.pem")) <>
             File.read!(Path.join(current, "key.pem")) == pem

    assert byte_size(fingerprint) == 64
    assert {:ok, %{mode: mode}} = File.stat(Path.join(current, "key.pem"))
    assert Bitwise.band(mode, 0o777) == 0o600
    assert {:ok, %{mode: mode}} = File.stat(current)
    assert Bitwise.band(mode, 0o777) == 0o700
  end

  test "additional probes require complete endpoint configuration", ctx do
    config = additional_probe(ctx.json)
    assert {:ok, _} = Config.parse(config)

    for options <- [%{"connect_host" => nil}, %{"port" => 0}, %{"client_key_file" => "/key"}] do
      assert {:error, :invalid_configuration} = Config.parse(additional_probe(ctx.json, options))
    end
  end

  test "the client-certificate-required expectation is boolean and forbids probe credentials",
       ctx do
    flag = "expect_client_certificate_required"

    assert {:ok,
            %{certificates: [%{additional_probes: [%{expect_client_certificate_required: true}]}]}} =
             Config.parse(additional_probe(ctx.json, %{flag => true}))

    assert {:ok, _} = Config.parse(additional_probe(ctx.json, %{flag => false}))

    assert {:error, :invalid_configuration} =
             Config.parse(additional_probe(ctx.json, %{flag => "true"}))

    assert {:error, :invalid_configuration} =
             Config.parse(
               additional_probe(ctx.json, %{
                 flag => true,
                 "client_certificate_file" => "/client.pem",
                 "client_key_file" => "/client.key"
               })
             )
  end

  test "fetched and cached certificates must cover all configured SNI names", ctx do
    pem = material(ctx)
    source = source(ctx.json["socket_path"], fn _ -> {:ok, pem} end)
    on_exit(fn -> stop_source(source) end)

    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    current = Path.join(config.directory, "current")
    before = File.read_link!(current)

    assert {:ok, expanded} = Config.parse(additional_probe(ctx.json))
    assert {:error, :invalid_certificate_material} = Delivery.prepare(expanded)
    assert File.read_link!(current) == before

    stop_source(source)
    assert {:error, :invalid_current_generation} = Delivery.prepare(expanded)
    assert File.read_link!(current) == before
  end

  test "a prior manifest remains valid after adding a probe covered by the cached certificate",
       ctx do
    pem = material(ctx, names: ["localhost", "admin.localhost"])
    server = source(ctx.json["socket_path"], fn _ -> {:ok, pem} end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, %{fingerprints: fingerprints}} = Delivery.prepare(config)
    current = Path.join(config.directory, "current")
    before = File.read_link!(current)

    stop_source(server)
    assert {:ok, expanded} = Config.parse(additional_probe(ctx.json))

    assert {:ok, %{status: :prepared_existing, fingerprints: ^fingerprints}} =
             Delivery.prepare(expanded)

    assert File.read_link!(current) == before
  end

  test "transient prepare outage preserves verified unexpired material but denial fails", ctx do
    server = source(ctx.json["socket_path"], fn _ -> {:ok, material(ctx)} end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    {:ok, before} = File.read_link(Path.join(config.directory, "current"))
    stop_source(server)
    assert {:ok, %{status: :prepared_existing}} = Delivery.prepare(config)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
    File.rm!(config.socket_path)
    sealed = source(config.socket_path, fn _ -> {:error, "VAULT_SEALED"} end)
    assert {:ok, %{status: :prepared_existing}} = Delivery.prepare(config)
    stop_source(sealed)
    File.rm!(config.socket_path)
    denied = source(config.socket_path, fn _ -> {:error, "FORBIDDEN"} end)
    on_exit(fn -> stop_source(denied) end)
    assert {:error, :source_denied} = Delivery.prepare(config)
  end

  test "invalid source and failed validation preserve the complete previous batch", ctx do
    {:ok, state} = Agent.start_link(fn -> material(ctx) end)
    server = source(ctx.json["socket_path"], fn _ -> {:ok, Agent.get(state, & &1)} end)
    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    {:ok, before} = File.read_link(Path.join(config.directory, "current"))
    Agent.update(state, fn _ -> "invalid PEM" end)
    assert {:error, :invalid_certificate_material} = Delivery.prepare(config)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
    Agent.update(state, fn _ -> material(ctx) end)
    bad = %{config | validate_command: [System.find_executable("false")]}
    assert {:error, :validation_failed} = Delivery.prepare(bad)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
  end

  test "expired source certificates cannot be published", ctx do
    pem = material(ctx, expired: true)
    server = source(ctx.json["socket_path"], fn _ -> {:ok, pem} end)
    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:error, :invalid_certificate_material} = Delivery.prepare(config)
    refute File.exists?(Path.join(config.directory, "current"))
  end

  test "sync waits for a slow HEAD response without reloading a healthy listener", ctx do
    pem = material(ctx)
    server = source(ctx.json["socket_path"], fn _ -> {:ok, pem} end)
    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(%{ctx.json | "timeout_ms" => 4_000})
    assert {:ok, %{fingerprints: fingerprints}} = Delivery.prepare(config)
    current = Path.join(config.directory, "current")
    generation = File.read_link!(current)
    assert {:ok, _} = Application.ensure_all_started(:ssl)

    assert {:ok, listener} =
             :ssl.listen(0,
               mode: :binary,
               packet: :line,
               active: false,
               ip: {127, 0, 0, 1},
               certfile: to_charlist(Path.join(current, "site/fullchain.pem")),
               keyfile: to_charlist(Path.join(current, "site/key.pem"))
             )

    assert {:ok, {_, port}} = :ssl.sockname(listener)
    parent = self()

    responder =
      spawn(fn ->
        with {:ok, transport} <- :ssl.transport_accept(listener, 5_000),
             {:ok, socket} <- :ssl.handshake(transport, 5_000) do
          try do
            request = :ssl.recv(socket, 0, 5_000)
            Process.sleep(1_400)

            response =
              :ssl.send(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
              )

            send(parent, {:slow_head_response, request, response})
          after
            :ssl.close(socket)
          end
        end
      end)

    on_exit(fn ->
      :ssl.close(listener)
      if Process.alive?(responder), do: Process.exit(responder, :kill)
    end)

    [site] = config.certificates

    config = %{
      config
      | certificates: [%{site | port: port}],
        reload_command: [System.find_executable("false")]
    }

    started = System.monotonic_time(:millisecond)
    assert {:ok, %{status: :adopted, fingerprints: ^fingerprints}} = Delivery.sync(config)
    assert System.monotonic_time(:millisecond) - started >= 1_400
    assert_receive {:slow_head_response, {:ok, "HEAD / HTTP/1.1\r\n"}, :ok}, 1_000
    assert File.read_link!(current) == generation
  end

  @tag skip:
         if(is_nil(@caddy),
           do: "set SECRETHUB_TEST_CADDY to run real Caddy adoption",
           else: false
         )
  test "sync adopts a rotated certificate in real Caddy and rolls back probe failure", ctx do
    real_caddy(ctx, @caddy)
  end

  test "one denied member prevents an entire batch from moving during an outage", ctx do
    [site] = ctx.json["certificates"]
    second = %{site | "name" => "second", "entry_id" => "00000000-0000-4000-8000-000000000002"}
    {:ok, state} = Agent.start_link(fn -> :available end)

    server =
      source(ctx.json["socket_path"], fn params ->
        case Agent.get(state, & &1) do
          :available ->
            {:ok, material(ctx)}

          :denied ->
            if params["entry_id"] == @entry,
              do: {:error, "UNAVAILABLE"},
              else: {:error, "FORBIDDEN"}
        end
      end)

    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(%{ctx.json | "certificates" => [site, second]})
    assert {:ok, %{fingerprints: %{"site" => _, "second" => _}}} = Delivery.prepare(config)
    {:ok, before} = File.read_link(Path.join(config.directory, "current"))
    Agent.update(state, fn _ -> :denied end)
    assert {:error, :source_denied} = Delivery.prepare(config)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
  end

  test "concurrent invocations serialize across fixed validation and leave a coherent batch",
       ctx do
    parent = self()
    pem = material(ctx)

    server =
      source(ctx.json["socket_path"], fn _ ->
        send(parent, :fetched)
        {:ok, pem}
      end)

    on_exit(fn -> stop_source(server) end)
    # Hold the first validation open until the test has observed lock contention.
    # Process startup and certificate fsync can both exceed ExUnit's receive timeout.
    validating = Path.join(ctx.dir, "validating")
    release = Path.join(ctx.dir, "release")

    validator = [
      System.find_executable("sh"),
      "-c",
      ~S(: > "$1" && while [ ! -f "$2" ]; do sleep 0.02; done),
      "validate",
      validating,
      release
    ]

    assert {:ok, config} =
             Config.parse(%{ctx.json | "validate_command" => validator, "timeout_ms" => 10_000})

    first = Task.async(fn -> Delivery.prepare(config) end)
    assert_receive :fetched, 5_000

    assert Enum.any?(1..500, fn _ ->
             Process.sleep(20)
             File.exists?(validating)
           end)

    lock = Path.join(config.directory, ".delivery.lock")
    assert {_, 42} = System.cmd(config.flock_path, ["-n", "-E", "42", lock, "true"])
    second = Task.async(fn -> Delivery.prepare(config) end)
    refute_receive :fetched, 100
    File.touch!(release)

    assert {:ok, %{status: :prepared, fingerprints: fingerprints}} = Task.await(first, 10_000)
    assert_receive :fetched, 5_000
    assert {:ok, %{status: :prepared, fingerprints: ^fingerprints}} = Task.await(second, 10_000)
  end

  test "malformed Agent replies never authorize reuse of stored material", ctx do
    server = source(ctx.json["socket_path"], fn _ -> {:ok, material(ctx)} end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    stop_source(server)
    File.rm!(config.socket_path)

    malformed =
      source(config.socket_path, fn _ ->
        {:raw, %{request_id: "wrong", status: "ok", data: %{value: "private material"}}}
      end)

    on_exit(fn -> stop_source(malformed) end)
    assert {:error, :invalid_source_response} = Delivery.prepare(config)
  end

  test "identical authorized batches keep the current immutable generation", ctx do
    pem = material(ctx)
    server = source(ctx.json["socket_path"], fn _ -> {:ok, pem} end)
    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    {:ok, before} = File.read_link(Path.join(config.directory, "current"))
    assert {:ok, _} = Delivery.prepare(config)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
  end

  test "fallback rejects modified manifests", ctx do
    server = source(ctx.json["socket_path"], fn _ -> {:ok, material(ctx)} end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    stop_source(server)
    manifest = Path.join(config.directory, "current/manifest.json")
    File.write!(manifest, "{}")
    assert {:error, :invalid_current_generation} = Delivery.prepare(config)
  end

  test "fallback revalidates expired disk certificates and rejects symlinked key files", ctx do
    server = source(ctx.json["socket_path"], fn _ -> {:ok, material(ctx)} end)
    assert {:ok, config} = Config.parse(ctx.json)
    assert {:ok, _} = Delivery.prepare(config)
    stop_source(server)
    current = Path.join(config.directory, "current/site")
    entries = :public_key.pem_decode(material(ctx, expired: true))
    {certificates, keys} = Enum.split_with(entries, &match?({:Certificate, _, _}, &1))
    File.write!(Path.join(current, "fullchain.pem"), :public_key.pem_encode(certificates))
    File.write!(Path.join(current, "key.pem"), :public_key.pem_encode(keys))
    assert {:error, :invalid_current_generation} = Delivery.prepare(config)
    external = Path.join(ctx.dir, "external-key")
    File.rename!(Path.join(current, "key.pem"), external)
    File.ln_s!(external, Path.join(current, "key.pem"))
    assert {:error, :invalid_current_generation} = Delivery.prepare(config)
  end

  test "CLI distinguishes preparation from adoption and never prints returned material", ctx do
    {:ok, state} = Agent.start_link(fn -> material(ctx) end)
    server = source(ctx.json["socket_path"], fn _ -> {:ok, Agent.get(state, & &1)} end)
    on_exit(fn -> stop_source(server) end)
    path = Path.join(ctx.dir, "delivery.json")
    File.write!(path, Jason.encode!(ctx.json))

    assert capture_io(fn -> assert CLI.run(["prepare", "--config", path]) == 0 end) ==
             "Caddy certificates prepared; adoption not yet verified.\n"

    Agent.update(state, fn _ -> "PRIVATE-MATERIAL-SENTINEL" end)
    error = capture_io(:stderr, fn -> assert CLI.run(["prepare", "--config", path]) == 1 end)
    assert error =~ "invalid_certificate_material"
    refute error =~ "PRIVATE-MATERIAL-SENTINEL"
  end

  @tag skip:
         if(is_nil(@caddy),
           do: "set SECRETHUB_TEST_CADDY to run real Caddy adoption",
           else: false
         )
  test "a secondary SNI must serve the new certificate and accept an mTLS request", ctx do
    real_caddy(ctx, @caddy, true)
  end

  defp real_caddy(ctx, caddy, mtls \\ false) do
    port = unused_port()
    secondary_port = unused_port()
    admin_port = unused_port()
    caddyfile = Path.join(ctx.dir, "Caddyfile")
    json = put_in(ctx.json, ["certificates", Access.at(0), "port"], port)

    {json, tls_block} =
      if mtls do
        key = X509.PrivateKey.new_ec(:secp256r1)

        cert =
          X509.Certificate.new(
            X509.PublicKey.derive(key),
            "/CN=delivery-probe",
            ctx.root,
            ctx.root_key,
            template: :server,
            extensions: [ext_key_usage: Extension.ext_key_usage([:clientAuth])]
          )

        certificate_file = Path.join(ctx.dir, "probe.pem")
        key_file = Path.join(ctx.dir, "probe-key.pem")
        File.write!(certificate_file, X509.Certificate.to_pem(cert))
        File.write!(key_file, X509.PrivateKey.to_pem(key))

        json =
          additional_probe(json, %{
            "port" => secondary_port,
            "client_certificate_file" => certificate_file,
            "client_key_file" => key_file
          })

        [site] = json["certificates"]

        {json,
         "{\n client_auth {\n mode require_and_verify\n trust_pool file #{site["ca_file"]}\n }\n}"}
      else
        {json, ""}
      end

    json = %{
      json
      | "validate_command" => [caddy, "validate", "--config", caddyfile, "--adapter", "caddyfile"],
        "reload_command" => [
          caddy,
          "reload",
          "--config",
          caddyfile,
          "--adapter",
          "caddyfile",
          "--address",
          "127.0.0.1:#{admin_port}",
          "--force"
        ]
    }

    primary_config = """
    {
      admin 127.0.0.1:#{admin_port}
      auto_https off
    }
    https://localhost:#{port} {
      bind 127.0.0.1
      tls #{json["directory"]}/current/site/fullchain.pem #{json["directory"]}/current/site/key.pem
      respond "delivery test"
    }
    """

    secondary_config = """
    https://admin.localhost:#{secondary_port} {
      bind 127.0.0.1
      tls #{json["directory"]}/current/site/fullchain.pem #{json["directory"]}/current/site/key.pem #{tls_block}
      respond "delivery test"
    }
    """

    File.write!(
      caddyfile,
      IO.iodata_to_binary([primary_config, if(mtls, do: secondary_config, else: "")])
    )

    names = if mtls, do: ["localhost", "admin.localhost"], else: ["localhost"]
    new_material = fn -> material(ctx, names: names) end
    {:ok, state} = Agent.start_link(new_material)
    server = source(json["socket_path"], fn _ -> {:ok, Agent.get(state, & &1)} end)
    on_exit(fn -> stop_source(server) end)
    assert {:ok, config} = Config.parse(json)
    assert {:ok, %{fingerprints: first}} = Delivery.prepare(config)

    process =
      Port.open({:spawn_executable, caddy}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: ["run", "--config", caddyfile, "--adapter", "caddyfile"]
      ])

    on_exit(fn ->
      System.cmd(caddy, ["stop", "--address", "127.0.0.1:#{admin_port}"], stderr_to_stdout: true)
      if Port.info(process), do: Port.close(process)
    end)

    wait_listener(port)
    if mtls, do: wait_listener(secondary_port)
    # A periodic check must not unload healthy WebSocket connections.
    no_reload = %{config | reload_command: [System.find_executable("false")]}
    assert {:ok, %{status: :adopted, fingerprints: ^first}} = Delivery.sync(no_reload)

    # A previous prepare can leave disk ahead of the running listener.
    Agent.update(state, fn _ -> new_material.() end)
    assert {:ok, %{status: :prepared, fingerprints: staged}} = Delivery.prepare(config)
    refute first == staged
    assert {:ok, %{status: :adopted, fingerprints: ^staged}} = Delivery.sync(config)
    assert {:ok, %{status: :adopted, fingerprints: ^staged}} = Delivery.sync(no_reload)
    Agent.update(state, fn _ -> new_material.() end)
    assert {:ok, %{status: :adopted, fingerprints: second}} = Delivery.sync(config)
    refute second == staged
    # The fixed reload command fails once, then permits restoration and verifies A/B on TLS.
    marker = Path.join(ctx.dir, "fail-reload-once")
    File.write!(marker, "fail")
    reload_script = Path.join(ctx.dir, "reload")

    File.write!(
      reload_script,
      "#!#{System.find_executable("sh")}\nif test -f '#{marker}'; then '#{System.find_executable("rm")}' '#{marker}'; exit 1; fi\nexec '#{caddy}' reload --config '#{caddyfile}' --adapter caddyfile --address '127.0.0.1:#{admin_port}' --force\n"
    )

    File.chmod!(reload_script, 0o700)
    Agent.update(state, fn _ -> new_material.() end)

    assert {:error, {:adoption_failed, :reload_failed, :rolled_back}} =
             Delivery.sync(%{config | reload_command: [reload_script]})

    assert {:ok, %{fingerprints: ^second}} = Delivery.verify_current(config)
    {:ok, before} = File.read_link(Path.join(config.directory, "current"))
    Agent.update(state, fn _ -> new_material.() end)
    [site] = config.certificates
    broken = %{config | certificates: [%{site | port: unused_port()}]}
    assert {:error, {:adoption_failed, :probe_failed, :rollback_failed}} = Delivery.sync(broken)
    assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
    # Verify the restored listener via the original reachable probe.
    assert {:ok, %{status: :adopted, fingerprints: ^second}} = Delivery.verify_current(config)

    if mtls do
      [probe] = site.additional_probes

      no_identity = %{probe | client_certificate_file: nil, client_key_file: nil}

      without_client_identity = %{
        config
        | certificates: [%{site | additional_probes: [no_identity]}],
          timeout_ms: 300
      }

      capture_log(fn ->
        assert {:error, :probe_failed} = Delivery.verify_current(without_client_identity)
      end)

      assert_client_certificate_required(config, no_identity, second)

      failed_secondary = Path.join(ctx.dir, "failed-secondary.Caddyfile")
      File.write!(failed_secondary, primary_config)
      File.write!(marker, "fail")

      reload_script_for_secondary(
        reload_script,
        marker,
        caddy,
        caddyfile,
        failed_secondary,
        admin_port
      )

      Agent.update(state, fn _ -> new_material.() end)

      assert {:error, {:adoption_failed, :probe_failed, :rolled_back}} =
               Delivery.sync(%{config | reload_command: [reload_script]})

      assert {:ok, ^before} = File.read_link(Path.join(config.directory, "current"))
      assert {:ok, %{status: :adopted, fingerprints: ^second}} = Delivery.verify_current(config)
    end

    {_, 0} =
      System.cmd(caddy, ["stop", "--address", "127.0.0.1:#{admin_port}"], stderr_to_stdout: true)

    receive do
      {^process, {:exit_status, 0}} -> :ok
    after
      5_000 -> flunk("Caddy did not stop")
    end

    restarted =
      Port.open({:spawn_executable, caddy}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: ["run", "--config", caddyfile, "--adapter", "caddyfile"]
      ])

    on_exit(fn -> if Port.info(restarted), do: Port.close(restarted) end)
    wait_listener(port)
    assert {:ok, %{status: :adopted, fingerprints: ^second}} = Delivery.verify_current(config)
  end

  defp assert_client_certificate_required(config, no_identity, expected) do
    [site] = config.certificates
    requiring = Map.put(no_identity, :expect_client_certificate_required, true)
    protected = %{config | certificates: [%{site | additional_probes: [requiring]}]}

    capture_log(fn ->
      assert {:ok, %{status: :adopted, fingerprints: ^expected}} =
               Delivery.verify_current(protected)
    end)

    public_probe = %{requiring | server_name: site.server_name, port: site.port}

    wrong_policy = %{
      config
      | certificates: [%{site | additional_probes: [public_probe]}],
        timeout_ms: 300
    }

    assert {:error, :probe_failed} = Delivery.verify_current(wrong_policy)
  end

  defp material(ctx, opts \\ []) do
    key = X509.PrivateKey.new_ec(:secp256r1)
    now = DateTime.utc_now()

    validity =
      if opts[:expired],
        do: Validity.new(DateTime.add(now, -7200), DateTime.add(now, -3600)),
        else: Validity.new(DateTime.add(now, -60), DateTime.add(now, 3600))

    cert =
      X509.Certificate.new(X509.PublicKey.derive(key), "/CN=localhost", ctx.root, ctx.root_key,
        template: :server,
        validity: validity,
        extensions: [subject_alt_name: Extension.subject_alt_name(opts[:names] || ["localhost"])]
      )

    X509.Certificate.to_pem(cert) <>
      X509.Certificate.to_pem(ctx.root) <> X509.PrivateKey.to_pem(key)
  end

  defp additional_probe(json, options \\ %{}) do
    [site] = json["certificates"]

    probe =
      site
      |> Map.drop(["name", "entry_id"])
      |> Map.put("server_name", "admin.localhost")
      |> Map.merge(options)

    put_in(json, ["certificates", Access.at(0), "additional_probes"], [probe])
  end

  defp reload_script_for_secondary(script, marker, caddy, caddyfile, failed_secondary, admin_port) do
    File.write!(script, """
    #!#{System.find_executable("sh")}
    config='#{caddyfile}'
    if test -f '#{marker}'; then
      '#{System.find_executable("rm")}' '#{marker}'
      config='#{failed_secondary}'
    fi
    exec '#{caddy}' reload --config "$config" --adapter caddyfile --address '127.0.0.1:#{admin_port}' --force
    """)
  end

  defp source(path, handler) do
    {:ok, socket} =
      :gen_tcp.listen(0, [
        :binary,
        {:ifaddr, {:local, path}},
        packet: :line,
        active: false,
        reuseaddr: true
      ])

    pid = spawn(fn -> accept(socket, handler) end)
    {pid, socket}
  end

  defp accept(listener, handler) do
    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        {:ok, line} = :gen_tcp.recv(socket, 0, 5_000)

        %{"request_id" => id, "action" => "credential_get", "params" => params} =
          Jason.decode!(line)

        response =
          case handler.(params) do
            {:ok, pem} -> %{request_id: id, status: "ok", data: %{value: pem}}
            {:error, code} -> %{request_id: id, status: "error", error: %{code: code}}
            {:raw, response} -> response
          end

        :gen_tcp.send(socket, Jason.encode!(response) <> "\n")
        :gen_tcp.close(socket)
        accept(listener, handler)

      {:error, :closed} ->
        :ok
    end
  end

  defp stop_source({pid, socket}) do
    :gen_tcp.close(socket)
    if Process.alive?(pid), do: Process.exit(pid, :kill)
  end

  defp unused_port do
    {:ok, socket} = :gen_tcp.listen(0, [:binary, active: false])
    {:ok, port} = :inet.port(socket)
    :gen_tcp.close(socket)
    port
  end

  defp wait_listener(port, attempts \\ 100)
  defp wait_listener(_port, 0), do: flunk("Caddy listener did not start")

  defp wait_listener(port, attempts) do
    case :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 100) do
      {:ok, socket} ->
        :gen_tcp.close(socket)

      _ ->
        Process.sleep(25)
        wait_listener(port, attempts - 1)
    end
  end
end
