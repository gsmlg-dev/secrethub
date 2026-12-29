defmodule SecretHub.Web.OperatorPairingTest do
  use SecretHub.Web.ConnCase, async: false
  import Ecto.Query, only: [from: 2]
  alias SecretHub.Core.Agents.Enrollment, as: AgentEnrollment
  alias SecretHub.Core.Auth.{AppRole, CliAccess}
  alias SecretHub.Core.Operator.{Authorizations, Device, Enrollment, Operation, Proof, Push}
  alias SecretHub.Core.PKI.{CA, CSR}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Shamir
  alias SecretHub.Shared.Schemas.AuditLog
  alias SecretHub.Web.OperatorEndpoint
  alias X509.{Certificate, PrivateKey, PublicKey}
  alias X509.Certificate.Extension
  @moduletag :tmp_dir

  setup %{tmp_dir: dir} = ctx do
    issuer = PrivateKey.new_ec(:secp256r1)
    ca = Certificate.self_signed(issuer, "/CN=Test Operator CA", template: :root_ca)
    path = Path.join(dir, "devices.json")
    File.write!(path, Jason.encode!(%{environment_id: "lab", devices: []}))
    proxy = Proof.hex(:crypto.strong_rand_bytes(32))

    config = %{
      origin: "https://operator.example.test",
      environment_id: "lab",
      transactions: true,
      authorizations: true,
      push_enabled: ctx[:push] == true,
      vault_enabled: true,
      node_ref: "node1",
      vault_ref: "main",
      client_ca: Proof.ca!(Certificate.to_pem(ca)),
      issuer_sha256: Proof.hex(Certificate.to_der(ca)),
      session_key: Proof.hex(:crypto.strong_rand_bytes(32)),
      root_sha256: Proof.hex("test root"),
      devices_file: path,
      proxy_token_hash: Proof.sha(proxy)
    }

    if config.push_enabled do
      previous = Push.config()

      on_exit(fn ->
        if previous,
          do: Application.put_env(:secrethub_core, :operator_push, previous),
          else: Application.delete_env(:secrethub_core, :operator_push)
      end)

      Application.put_env(:secrethub_core, :operator_push, %{
        environment_id: "lab",
        issuer_sha256: config.issuer_sha256,
        providers: %{"ios" => %{mode: :capture, environment: "sandbox", pid: self()}}
      })
    end

    start_supervised!({OperatorEndpoint, server: false, operator: config})
    start_supervised!({SealState, operator_node_ref: "node1"})
    wait_loaded(100)
    new_phone(%{config: config, proxy: proxy, issuer: issuer})
  end

  defp new_phone(%{config: config, proxy: proxy, issuer: issuer}) do
    ca = config.client_ca
    {:ok, invite} = Enrollment.invite(config)
    kt = PrivateKey.new_ec(:secp256r1)
    ka = PrivateKey.new_ec(:secp256r1)

    leaf =
      Certificate.new(PublicKey.derive(kt), "/CN=Phone", ca, issuer,
        extensions: [ext_key_usage: Extension.ext_key_usage([:clientAuth])]
      )

    req = proof(invite, kt, ka)

    %{
      config: config,
      proxy: proxy,
      issuer: issuer,
      kt: kt,
      ka: ka,
      leaf: Base.encode64(Certificate.to_der(leaf)),
      hash: Proof.hex(Certificate.to_der(leaf)),
      pair: invite.pair_id,
      source: invite.source,
      req: req
    }
  end

  test "management page issues a short-lived invitation through the browser pipeline", ctx do
    assert get(ctx.conn, "/admin/operator-devices") |> html_response(200) =~
             "Mobile operator devices"

    page = post(ctx.conn, "/admin/operator-devices", %{"action" => "invite"})
    assert get_resp_header(page, "cache-control") == ["no-store"]
    html = html_response(page, 200)
    assert html =~ "Verification code"
    assert html =~ "secrethub-invitation.json"
    assert [_, raw] = Regex.run(~r|href="data:application/json;base64,([^"]+)"|, html)
    source = Base.decode64!(raw)
    assert Jason.decode!(source)["environment_id"] == "lab"
    assert html =~ String.upcase(binary_part(Proof.hex(source), 0, 8))
    png = source |> EQRCode.encode(:m) |> EQRCode.png(width: 640)
    assert html =~ "data:image/png;base64," <> Base.encode64(png)

    review =
      post(ctx.conn, "/admin/operator-devices", %{
        "action" => "review",
        "pair_id" => ctx.pair,
        "request" => ctx.req
      })
      |> html_response(200)

    assert review =~ "Both fingerprints"
    assert review =~ ~s(value="device.revoke")

    {:ok, keys} = Enrollment.review(ctx.config, ctx.pair, ctx.req)

    registration =
      post(ctx.conn, "/admin/operator-devices", %{
        "action" => "register",
        "pair_id" => ctx.pair,
        "request" => ctx.req,
        "certificate" => ctx.leaf,
        "kt" => keys.kt_sha256,
        "ka" => keys.key_id,
        "reviewed" => "yes",
        "grants" => ["device.read"]
      })

    assert get_resp_header(registration, "cache-control") == ["no-store"]
    html = html_response(registration, 200)
    assert html =~ "secrethub-registration.json"
    assert [_, encoded] = Regex.run(~r|href="data:application/json;base64,([^"]+)"|, html)
    response = encoded |> Base.decode64!() |> Jason.decode!()
    assert response["capabilities"] == ["status.read", "device.read"]
    assert response["client_leaf_der"] == ctx.leaf
  end

  test "proof binds both keys, label, original invitation and direct client issuer", c do
    invalid = String.replace(c.req, "testPhone", "otherPhone")
    assert {:error, :invalid_proof} = Enrollment.review(c.config, c.pair, invalid)
    assert {:ok, k} = Enrollment.review(c.config, c.pair, c.req)

    bad =
      Certificate.new(PublicKey.derive(c.ka), "/CN=Phone", c.config.client_ca, c.issuer,
        extensions: [ext_key_usage: Extension.ext_key_usage([:clientAuth])]
      )

    select = %{kt: k.kt_sha256, ka: k.key_id, allow: true}

    assert {:error, :certificate_invalid} =
             Enrollment.register(
               c.config,
               c.pair,
               c.req,
               Base.encode64(Certificate.to_der(bad)),
               select
             )

    assert {:error, :invalid_proof} =
             Enrollment.register(c.config, c.pair, c.req, c.leaf, %{select | kt: k.key_id})

    assert {:ok, _} = Enrollment.cancel(c.config, c.pair)
    assert {:error, :expired} = Enrollment.register(c.config, c.pair, c.req, c.leaf, select)
  end

  test "pending device is isolated, CSRF and Ka are required and revocation immediately wins",
       c do
    c = register(c, false)
    assert {:error, :expired} = Enrollment.review(c.config, c.pair, c.req)
    assert get_api(c, "status").status == 403
    c = bootstrap(c, "pending")
    request = activation(c)
    assert post_api(%{c | csrf: "invalid"}, "challenges", request).status == 403
    challenge = post_api(c, "challenges", request) |> data()
    assert post_api(c, "challenges", request).status == 409
    assert post_api(c, "decisions", signed(challenge, c.kt)).status == 403
    decision = signed(challenge, c.ka)
    assert post_api(c, "decisions", decision) |> data() |> Map.get("result") == "activated"
    assert post_api(c, "decisions", decision) |> data() |> Map.get("result") == "activated"
    c = bootstrap(c, "active")
    assert get_api(c, "status") |> data() |> Map.get("share_generation") == nil
    assert post_api(c, "challenges", %{request | action: "vault.contribute"}).status == 403
    assert {:ok, _} = Enrollment.revoke(c.config, c.id)
    assert get_api(c, "bootstrap").status == 403
    assert post_api(c, "decisions", decision).status == 403
  end

  test "bound commitment and matching generation deliver exactly one contribution per device",
       c do
    {:ok, [a, b, c3 | _]} = SealState.initialize(5, 3)
    c = c |> register(true) |> activate()
    {id, decision} = contribution(c, a)
    wrong = put_in(decision, [:secret_input, :value], Shamir.encode_share(b))
    assert post_api(c, "decisions", wrong).status == 403
    assert SealState.status().progress == 0
    receipt = post_api(c, "decisions", decision) |> data()
    assert receipt["result"] == "contributed"
    assert receipt == data(get_api(c, "operations/" <> id))
    assert receipt == data(post_api(c, "decisions", decision))
    {_, dup} = contribution(c, b)
    assert data(post_api(c, "decisions", dup))["result"] == "already_contributed"
    assert SealState.status().progress == 1
    assert {:ok, _} = SealState.unseal(b)
    assert {:ok, _} = SealState.unseal(c3)
    assert data(get_api(c, "status"))["state"] == "unsealed"
  end

  test "status opts into managed expiry and a device-specific epoch snapshot", c do
    {:ok, [a, b | _]} = SealState.initialize(3, 2)
    c = c |> register(true) |> activate()
    other = c |> new_phone() |> register(true) |> activate()
    before = data(get_api(c, "status"))
    refute Map.has_key?(before, "contributed")
    refute Map.has_key?(before, "certificate_expires_at")

    invalid =
      Plug.Test.conn(:get, "/operator/v1/status") |> put_req_header("x-secrethub-status", "3")

    assert dispatch_api(invalid, c).status == 400
    assert status_v2(c)["contributed"] == false
    expires = Repo.get!(Device, c.id).not_after
    assert status_v2(c)["certificate_expires_at"] == DateTime.to_iso8601(expires)

    {_, decision} = contribution(c, a)
    assert data(post_api(c, "decisions", decision))["result"] == "contributed"
    assert %{"contributed" => true, "progress" => 1, "epoch" => epoch} = status_v2(c)
    assert %{"contributed" => false, "progress" => 1, "epoch" => ^epoch} = status_v2(other)
    refute Map.has_key?(SealState.operator_status(), :contributed)
    assert {:ok, _} = SealState.unseal(b)
    assert %{"contributed" => false, "state" => "unsealed", "epoch" => next} = status_v2(c)
    refute epoch == next
  end

  defp status_v2(c) do
    Plug.Test.conn(:get, "/operator/v1/status")
    |> put_req_header("x-secrethub-status", "2")
    |> dispatch_api(c)
    |> data()
  end

  test "a Web share between review and decision invalidates the challenge", c do
    {:ok, [a, b | _]} = SealState.initialize(3, 2)
    c = c |> register(true) |> activate()
    {_, decision} = contribution(c, a)
    {:ok, _} = SealState.unseal(b)
    assert post_api(c, "decisions", decision).status == 409
    assert SealState.status().progress == 1
    {_, fresh} = contribution(c, a)
    assert data(post_api(c, "decisions", fresh))["result"] == "unsealed"
    refute SealState.sealed?()
  end

  test "revocation between acceptance and persistence prevents the final share", c do
    {:ok, [web, mobile | _]} = SealState.initialize(3, 2)
    assert {:ok, %{progress: 1}} = SealState.unseal(web)
    c = c |> register(true) |> activate()
    {id, decision} = contribution(c, mobile)
    before = SealState.operator_status()

    # Pause dispatch after the caller commits acceptance and before SealState
    # checks out the shared sandbox connection. Only the test ref is forwarded.
    server = Process.whereis(SealState)
    ref = make_ref()
    :ok = :sys.install(server, {&pause_contribution/3, %{owner: self(), ref: ref}})
    task = Task.async(fn -> post_api(c, "decisions", decision) |> data() end)

    try do
      receive do
        {:accepted, ^ref} -> :ok
      after
        3_000 -> flunk("contribution did not reach SealState")
      end

      assert Repo.get!(Operation, decision.challenge_id).state == "accepted"
      assert {:ok, _} = Enrollment.revoke(c.config, c.id)
    after
      send(server, {:resume, ref})
    end

    assert %{"state" => "accepted", "result" => nil} = Task.await(task)
    assert Repo.get!(Operation, decision.challenge_id).state == "accepted"
    assert SealState.operator_status() == before
    assert {:error, :sealed} = SealState.get_master_key()
    assert get_api(c, "operations/" <> id).status == 403
    assert post_api(c, "decisions", decision).status == 403
  end

  test "a sealed Vault, old profiles, missing read grants and invalid grants fail closed", c do
    assert {:error, :forbidden} = Authorizations.grants(c.config, ["ssh.approve"])
    assert {:error, :forbidden} = Authorizations.grants(c.config, ["admin"])

    assert {:error, :forbidden} =
             Authorizations.grants(%{c.config | authorizations: false}, ["access.read"])

    c = c |> register(false, ["inbox.read"]) |> activate()
    assert get_api(c, "requests?kind=cli").status == 423
    unseal!()
    assert get_api(c, "access?kind=cli").status == 403
    assert get_api(c, "roles?kind=cli").status == 403
    assert get_api(c, "requests?kind=ssh&kind=agent").status == 404
    {:ok, req} = CliAccess.create_request(%{}, "127.0.0.1")
    assert %{"items" => [row]} = data(get_api(c, "requests?kind=cli"))
    assert row["allowed_actions"] == []
    assert post_api(c, "challenges", command(row, "cli.reject")).status == 403
    assert {:pending, _} = CliAccess.poll_request(req.request_id)
  end

  test "security projections require separate grants and return public metadata only", c do
    c = c |> register(false, ~w(device.read pki.read audit.read)) |> activate()
    for path <- ~w(devices certificates audit), do: assert(get_api(c, path).status == 423)
    unseal!()
    assert get_api(c, "requests?kind=cli").status == 403
    assert get_api(c, "devices?kind=cli").status == 404
    assert get_api(c, "audit?cursor=invalid").status == 400

    assert %{"items" => [device]} = data(get_api(c, "devices"))
    assert device["id"] == c.id
    assert device["kind"] == "device"
    assert ["Client certificate", c.hash] in device["facts"]
    refute Jason.encode!(device) =~ "spki"

    {:ok, _} = CA.generate_root_ca("Operator Business CA", "SecretHub Test", key_size: 2048)
    assert %{"items" => [ca]} = data(get_api(c, "certificates"))
    assert ca["kind"] == "certificate"
    assert ["CA type", "root_ca"] in ca["facts"]
    assert length(ca["facts"]) == 4
    refute Jason.encode!(ca) =~ "BEGIN"

    assert %{"items" => [event, registration]} = data(get_api(c, "audit"))
    assert event["title"] == "operator.activated"
    assert registration["title"] == "operator.registered"
    assert event["kind"] == "audit"
    assert [["Recorded at", _], ["Device ID", id]] = event["facts"]
    assert id == c.id

    for {section, row} <- [{"devices", device}, {"certificates", ca}, {"audit", event}] do
      assert data(get_api(c, section <> "/" <> row["id"])) == row
      assert row["allowed_actions"] == []
      assert get_api(c, section <> "/" <> Ecto.UUID.generate()).status == 404
      assert get_api(c, section <> "/" <> row["id"] <> "?ignored=1").status == 404
    end
  end

  test "device revocation requires a separate grant, a distinct active target and an unsealed Vault",
       c do
    assert {:error, :forbidden} = Authorizations.grants(c.config, ["device.revoke"])

    assert {:error, :forbidden} =
             Authorizations.grants(
               %{c.config | authorizations: false},
               ~w(device.read device.revoke)
             )

    a = c |> register(false, ~w(device.read device.revoke)) |> activate()
    b = c |> new_phone() |> register(false, ~w(device.read)) |> activate()
    assert get_api(a, "devices").status == 423
    unseal!()
    self_row = data(get_api(a, "devices/" <> a.id))
    assert self_row["allowed_actions"] == []
    assert ["Last status check", _] = List.last(self_row["facts"])
    assert post_api(a, "challenges", command(self_row, "device.revoke")).status == 403
    peer = data(get_api(b, "devices/" <> a.id))
    assert peer["allowed_actions"] == []
    assert ["Last status check", _] = List.last(peer["facts"])
    assert post_api(b, "challenges", command(peer, "device.revoke")).status == 403

    pending = c |> new_phone() |> register(false)
    row = data(get_api(a, "devices/" <> pending.id))
    assert row["allowed_actions"] == []
    assert post_api(a, "challenges", command(row, "device.revoke")).status == 409
    assert Repo.get!(Device, pending.id).state == "pending"

    other = data(get_api(a, "devices/" <> b.id))

    Repo.get!(Device, b.id)
    |> Ecto.Changeset.change(environment_id: "elsewhere")
    |> Repo.update!()

    assert get_api(a, "devices/" <> b.id).status == 404
    assert post_api(a, "challenges", command(other, "device.revoke")).status == 409
    assert Repo.get!(Device, b.id).state == "active"
  end

  @tag :push
  test "a signed peer revocation unbinds push and links actor and target audits exactly once",
       c do
    a = c |> register(false, ~w(device.read device.revoke audit.read)) |> activate()

    b =
      c
      |> new_phone()
      |> register(false, ~w(inbox.read push.self device.read device.revoke))
      |> activate()

    unseal!()
    push = push_proof(b, data(get_api(b, "push")), Proof.hex(Ecto.UUID.generate()))
    assert data(post_api(b, "decisions", push))["result"] == "bound"
    assert Repo.get_by(Push.Endpoint, device_id: b.id)

    counter = data(get_api(b, "devices/" <> a.id))

    outstanding =
      post_api(b, "challenges", command(counter, "device.revoke")) |> data() |> signed(b.ka)

    row = data(get_api(a, "devices/" <> b.id))
    assert row["allowed_actions"] == ["device.revoke"]
    refute Enum.any?(row["facts"], fn [name, _] -> name == "Last status check" end)
    assert get_api(b, "status").status == 200
    assert row == data(get_api(a, "devices/" <> b.id))
    request = command(row, "device.revoke")
    challenge = data(post_api(a, "challenges", request))
    {:ok, payload} = Proof.unurl(challenge["payload_b64"])
    assert Jason.decode!(payload)["preview"] == %{"record" => row, "role" => nil}
    proof = signed(challenge, a.ka)
    assert get_api(b, "status").status == 200
    receipt = data(post_api(a, "decisions", proof))
    assert %{"action" => "device.revoke", "state" => "applied", "result" => "revoked"} = receipt
    assert receipt == data(post_api(a, "decisions", proof))
    assert receipt == data(get_api(a, "operations/" <> request.client_operation_id))
    assert post_api(b, "decisions", outstanding).status == 403
    assert get_api(b, "status").status == 403
    assert %Device{state: "revoked", device_version: 2} = Repo.get!(Device, b.id)
    assert %Device{state: "active", device_version: 1} = Repo.get!(Device, a.id)
    refute Repo.get_by(Push.Endpoint, device_id: b.id)
    assert data(get_api(a, "devices/" <> b.id))["allowed_actions"] == []
    assert data(get_api(a, "devices/" <> a.id))["allowed_actions"] == []

    audits = Repo.all(from(log in AuditLog, where: log.correlation_id == ^proof.challenge_id))
    assert length(audits) == 2
    assert Enum.any?(audits, &(&1.actor_id == a.id and &1.event_type == "operator.device.revoke"))
    assert Enum.any?(audits, &(&1.actor_id == b.id and &1.event_type == "operator.revoked"))
  end

  test "a failed peer revocation audit leaves registration and receipt unchanged", c do
    unseal!()
    a = c |> register(false, ~w(device.read device.revoke)) |> activate()
    b = c |> new_phone() |> register(false) |> activate()
    row = data(get_api(a, "devices/" <> b.id))
    request = command(row, "device.revoke")
    decision = post_api(a, "challenges", request) |> data() |> signed(a.ka)
    prior = Application.fetch_env(:secrethub_core, :audit_hmac_key_id)
    Application.put_env(:secrethub_core, :audit_hmac_key_id, "invalid/key/id")

    try do
      assert post_api(a, "decisions", decision).status == 503
      assert Repo.get!(Operation, decision.challenge_id).state == "pending"
      assert %Device{state: "active", device_version: 1} = Repo.get!(Device, b.id)
    after
      case prior do
        {:ok, id} -> Application.put_env(:secrethub_core, :audit_hmac_key_id, id)
        :error -> Application.delete_env(:secrethub_core, :audit_hmac_key_id)
      end
    end
  end

  test "a target version change invalidates a prepared revocation and Web can win the next race",
       c do
    a = c |> register(false, ~w(device.read device.revoke)) |> activate()
    b = c |> new_phone() |> register(false) |> activate()
    unseal!()

    prepare = fn ->
      row = data(get_api(a, "devices/" <> b.id))
      post_api(a, "challenges", command(row, "device.revoke")) |> data() |> signed(a.ka)
    end

    first = prepare.()
    Repo.get!(Device, b.id) |> Ecto.Changeset.change(device_version: 2) |> Repo.update!()
    assert post_api(a, "decisions", first).status == 409
    assert Repo.get!(Device, b.id).state == "active"
    second = prepare.()
    assert {:ok, _} = Enrollment.revoke(a.config, b.id)
    assert post_api(a, "decisions", second).status == 409
    assert Repo.get!(Device, b.id).device_version == 3
  end

  test "audit reads paginate only device changes from the current environment", c do
    unseal!()
    c = c |> register(false, ~w(audit.read)) |> activate()
    assert get_api(c, "devices").status == 403
    assert get_api(c, "devices/" <> c.id).status == 403
    assert get_api(c, "certificates").status == 403
    for _ <- 1..19, do: Enrollment.audit!("operator.cli.reject", c.id)
    Enrollment.audit!("operator.agent.reject", Ecto.UUID.generate())
    assert %{"items" => page, "next_cursor" => cursor} = data(get_api(c, "audit"))
    assert length(page) == 20
    assert List.last(page)["title"] == "operator.activated"

    assert %{"items" => [%{"title" => "operator.registered"}], "next_cursor" => nil} =
             data(get_api(c, "audit?cursor=" <> cursor))
  end

  test "push is opt-in, device-specific and requires an unsealed Vault", c do
    assert {:error, :forbidden} = Authorizations.grants(c.config, ["push.self"])

    assert {:error, :forbidden} =
             Authorizations.grants(%{c.config | push_enabled: false}, ~w(inbox.read push.self))

    c = c |> register(false, ["inbox.read"]) |> activate()
    unseal!()
    assert get_api(c, "push").status == 403
    assert get_api(c, "push?device_id=" <> c.id).status == 404
    assert get_api(c, "push/" <> c.id).status == 404
  end

  def capture_decision(_name, measurements, metadata, pid) do
    send(pid, {:decision_metric, measurements, metadata})
  end

  @tag :push
  test "signed binding is atomic, rejects token and environment substitution, and stores only ciphertext",
       c do
    c = c |> register(false, ~w(inbox.read push.self)) |> activate()
    assert get_api(c, "push").status == 423
    unseal!()
    status = data(get_api(c, "push"))
    assert status["state"] == "unbound"
    assert status["ios"] == "sandbox"
    token = Proof.hex(Ecto.UUID.generate())
    req = push_request(c.id, status, token)
    invalid = put_in(req, [:options, :environment], "production")
    assert post_api(c, "challenges", invalid).status == 403
    other = put_in(req, [:target, :id], Ecto.UUID.generate())
    assert post_api(c, "challenges", other).status == 409
    assert post_api(c, "challenges", Map.put(req, :push_token, token)).status == 409
    challenge = data(post_api(c, "challenges", req))
    {:ok, bytes} = Proof.unurl(challenge["payload_b64"])
    refute bytes =~ token

    assert Jason.decode!(bytes)["preview"] == %{
             "platform" => "ios",
             "environment" => "sandbox",
             "app_id" => "app.gsmlg.secrethub",
             "state" => "unbound"
           }

    proof = signed(challenge, c.ka)
    assert post_api(c, "decisions", proof).status == 403
    assert post_api(c, "decisions", Map.put(proof, :push_token, Proof.hex("other"))).status == 403
    assert Repo.all(Push.Endpoint) == []
    ref = make_ref()

    :ok =
      :telemetry.attach(
        ref,
        [:secrethub, :operator, :decision],
        &__MODULE__.capture_decision/4,
        self()
      )

    on_exit(fn -> :telemetry.detach(ref) end)
    decision = Map.put(proof, :push_token, token)
    assert %{"result" => "bound"} = receipt = data(post_api(c, "decisions", decision))
    assert_received {:decision_metric, %{count: 1, duration: elapsed} = measurements, meta}
    assert map_size(measurements) == 2 and elapsed >= 0
    assert meta == %{status: 200}
    assert data(post_api(c, "decisions", decision)) == receipt
    assert data(get_api(c, "operations/" <> req.client_operation_id)) == receipt
    new_status = data(get_api(c, "push"))
    assert new_status["state"] == "bound"
    assert new_status["token_sha256"] == Proof.hex(token)
    assert new_status["revision"] != status["revision"]
    [endpoint] = Repo.all(Push.Endpoint)
    assert endpoint.token_sha256 == Proof.hex(token)
    refute String.contains?(endpoint.token_ciphertext, token)
    refute inspect(endpoint) =~ endpoint.token_sha256
    refute Jason.encode!([receipt, new_status]) =~ token
    event = Ecto.UUID.generate()
    assert Push.deliver(%{endpoint | token_ciphertext: <<0>>}, event) == :permanent
    refute_received {:operator_push, _}
    assert Push.deliver(endpoint, event) == :ok
    assert_received {:operator_push, ^event}
    assert {:ok, _} = Enrollment.revoke(c.config, c.id)
    assert Repo.all(Push.Endpoint) == []
    assert Push.deliver(endpoint, event) == :permanent
    refute_received {:operator_push, _}
  end

  @tag :push
  test "refresh and removal invalidate old proofs and never redirect queued work", c do
    unseal!()
    c = c |> register(false, ~w(inbox.read push.self)) |> activate()
    s = data(get_api(c, "push"))
    old = push_proof(c, s, Proof.hex("old"))
    first = push_proof(c, s, Proof.hex("first"))
    assert data(post_api(c, "decisions", first))["result"] == "bound"
    [before] = Repo.all(Push.Endpoint)
    s = data(get_api(c, "push"))
    unbind = push_proof(c, s, nil)
    fresh = push_proof(c, s, Proof.hex("fresh"))
    assert data(post_api(c, "decisions", fresh))["result"] == "bound"
    [after_update] = Repo.all(Push.Endpoint)
    assert after_update.id == before.id
    refute after_update.revision == before.revision
    assert Push.deliver(before, Ecto.UUID.generate()) == :permanent
    assert post_api(c, "decisions", unbind).status == 409
    actual = push_proof(c, data(get_api(c, "push")), nil)
    assert data(post_api(c, "decisions", actual))["result"] == "unbound"
    assert data(get_api(c, "push"))["state"] == "unbound"
    assert post_api(c, "decisions", old).status == 409
    assert Repo.all(Push.Endpoint) == []
    refute_received {:operator_push, _}
  end

  @tag :push
  test "an approved device receives one opaque reminder for a fresh CLI request", c do
    unseal!()
    c = c |> register(false, ~w(inbox.read push.self)) |> activate()
    token = Proof.hex("capture")
    proof = push_proof(c, data(get_api(c, "push")), token)
    assert data(post_api(c, "decisions", proof))["result"] == "bound"
    {:ok, req} = CliAccess.create_request(%{"client_name" => "marker_private"}, "127.0.0.1")
    [delivery] = Repo.all(Push.Delivery)
    refute_received {:operator_push, _}

    for marker <- [token, req.request_id, req.user_code, "marker_private"] do
      refute inspect(delivery) =~ marker
    end

    assert :ok = Push.Outbox.drain()
    assert_received {:operator_push, id}
    assert id == delivery.id
    assert :ok = Push.Outbox.drain()
    refute_received {:operator_push, _}
  end

  defp push_request(id, status, token) do
    options =
      if token do
        %{
          platform: "ios",
          app_id: "app.gsmlg.secrethub",
          environment: "sandbox",
          token_sha256: Proof.hex(token)
        }
      else
        %{}
      end

    %{
      action: if(token, do: "push.bind", else: "push.unbind"),
      target: %{kind: "device", id: id},
      expected_revision: %{revision: status["revision"]},
      options: options,
      client_operation_id: Ecto.UUID.generate()
    }
  end

  defp push_proof(c, status, token) do
    proof = post_api(c, "challenges", push_request(c.id, status, token)) |> data() |> signed(c.ka)
    if token, do: Map.put(proof, :push_token, token), else: proof
  end

  test "signed CLI approval, one claim, renewal and revocation with no credential in projections",
       c do
    unseal!()
    c = c |> register(false, ~w(inbox.read access.read cli.decide cli.revoke)) |> activate()
    {:ok, issued} = AppRole.create_role("mobile-lab", policies: [])

    {:ok, request} =
      CliAccess.create_request(%{"client_name" => "lab", "private" => "omit"}, "127.0.0.1")

    assert %{"items" => [role]} = data(get_api(c, "roles?kind=cli"))
    assert role["state"] == "enabled"
    assert role == data(get_api(c, "roles/cli/" <> role["id"]))
    row = data(get_api(c, "requests/cli/" <> request.id))
    assert ["Verification code", request.user_code] in row["facts"]
    assert get_api(c, "requests/cli/" <> request.request_id).status == 404
    opts = %{role_ref: role["id"], role_revision: role["revision"]}
    assert post_api(c, "challenges", command(row, "cli.approve")).status == 400
    challenge = post_api(c, "challenges", command(row, "cli.approve", opts)) |> data()
    {:ok, bytes} = Proof.unurl(challenge["payload_b64"])
    assert Jason.decode!(bytes)["preview"] == %{"record" => row, "role" => role}

    for private <- [issued.role_id, issued.secret_id, request.request_id, "omit"] do
      refute bytes =~ private
    end

    signed = signed(challenge, c.ka)
    assert post_api(c, "decisions", Map.put(signed, :options, %{})).status == 403
    assert %{"result" => "approved"} = receipt = data(post_api(c, "decisions", signed))
    assert {:approved, %{token: original}} = CliAccess.poll_request(request.request_id)
    assert {:error, :already_consumed} = CliAccess.poll_request(request.request_id)
    assert {:ok, %{token: renewed}} = AppRole.renew_token(original)
    assert data(post_api(c, "decisions", signed)) == receipt
    assert data(get_api(c, "operations/" <> receipt["client_operation_id"])) == receipt
    access = data(get_api(c, "access/cli/" <> request.id))
    assert access["state"] == "claimed"
    refute Jason.encode!(access) =~ original
    assert %{"result" => "revoked"} = complete(c, access, "cli.revoke")

    for token <- [original, renewed] do
      assert {:error, _} = AppRole.verify_token(token)
      assert {:error, _} = AppRole.renew_token(token)
    end
  end

  test "signed cursor is scoped, stable and tamper resistant, concurrent Web decision wins", c do
    unseal!()
    c = c |> register(false, ~w(inbox.read cli.decide)) |> activate()
    for _ <- 1..21, do: {:ok, _} = CliAccess.create_request(%{}, "127.0.0.1")
    %{"items" => items, "next_cursor" => cursor} = data(get_api(c, "requests?kind=cli"))
    assert length(items) == 20

    assert %{"items" => [last], "next_cursor" => nil} =
             data(get_api(c, "requests?kind=cli&cursor=" <> cursor))

    refute last["id"] in Enum.map(items, & &1["id"])
    assert get_api(c, "requests?kind=agent&cursor=" <> cursor).status == 400
    assert get_api(c, "requests?kind=cli&cursor=" <> cursor <> "x").status == 400
    assert %{"result" => "rejected"} = complete(c, last, "cli.reject")
    row = hd(items)
    challenge = post_api(c, "challenges", command(row, "cli.reject")) |> data()
    {:ok, _} = CliAccess.reject_request(row["id"], "admin")
    assert post_api(c, "decisions", signed(challenge, c.ka)).status == 409
  end

  test "Agent status heartbeat keeps the preview, same-second reset invalidates it", c do
    unseal!()
    c = c |> register(false, ~w(inbox.read agent.decide access.read)) |> activate()
    {:ok, %{enrollment: e, pending_token: token}} = new_enrollment()
    row = data(get_api(c, "requests/agent/" <> e.id))
    refute Jason.encode!(row) =~ token
    refute Jason.encode!(row) =~ e.ssh_host_public_key
    {:ok, _} = AgentEnrollment.status(e.id, token)
    assert row == data(get_api(c, "requests/agent/" <> e.id))
    assert row["allowed_actions"] == ["agent.reject"]
    original = post_api(c, "challenges", command(row, "agent.reject")) |> data()
    {:ok, _} = AgentEnrollment.reset(e.id)
    assert post_api(c, "decisions", signed(original, c.ka)).status == 409
    latest = data(get_api(c, "requests/agent/" <> e.id))
    assert %{"result" => "rejected"} = complete(c, latest, "agent.reject")
    assert {:ok, %{status: :rejected}} = AgentEnrollment.status(e.id, token)
    assert data(get_api(c, "access/agent/" <> e.id))["allowed_actions"] == []
  end

  test "offline Agent reads preserve requests; signed approval gates Agent CSR and mTLS", c do
    alias SecretHub.Web.UnifiedAgentTLSFixture, as: TLS

    unseal!()
    c = c |> register(false, ~w(inbox.read access.read agent.decide)) |> activate()
    {:ok, _} = CA.generate_root_ca("Mobile Test CA", "SecretHub Test", key_size: 2048)
    endpoint = start_agent_tls!()
    host_key = PrivateKey.new_rsa(2048)
    public = PublicKey.derive(host_key)

    %{"enrollment_id" => id, "pending_token" => token} =
      agent_request(endpoint, "POST", "/v1/agent/enrollments", nil, %{
        hostname: "operator-agent",
        machine_id: "test-01",
        ssh_host_key_algorithm: "rsa",
        ssh_host_key_fingerprint: CSR.ssh_fingerprint(public),
        ssh_host_public_key:
          :ssh_file.encode([{public, []}], :openssh_key) |> IO.iodata_to_binary() |> String.trim()
      })

    e = AgentEnrollment.get_enrollment(id)
    stale = DateTime.add(DateTime.utc_now(:second), -120)
    Repo.update!(Ecto.Changeset.change(e, updated_at: stale))
    assert data(get_api(c, "requests?kind=agent"))["items"] == []
    assert AgentEnrollment.get_enrollment(e.id)
    {:ok, _} = AgentEnrollment.status(e.id, token)
    row = data(get_api(c, "requests/agent/" <> e.id))
    assert %{"result" => "approved_waiting_for_csr"} = complete(c, row, "agent.approve")
    assert {:error, :invalid_status} = AgentEnrollment.reject(e.id, "admin")

    base = "/v1/agent/enrollments/#{id}"

    %{
      "status" => "approved_waiting_for_csr",
      "agent_id" => agent_id,
      "required_csr_fields" => fields
    } =
      agent_request(endpoint, "GET", base <> "/status", token)

    assert is_binary(fields["challenge"])
    refute Jason.encode!(data(get_api(c, "access/agent/" <> id))) =~ fields["challenge"]

    tls_key = PrivateKey.new_rsa(2048)
    csr = agent_csr(fields, tls_key)

    proof =
      SecretHub.Shared.Crypto.AgentCSRProof.sign(host_key, %{
        enrollment_id: id,
        challenge: fields["challenge"],
        csr_pem: csr
      })

    %{
      "agent_id" => ^agent_id,
      "certificate_pem" => cert_pem,
      "certificate_fingerprint" => fingerprint
    } =
      agent_request(endpoint, "POST", base <> "/csr", token, %{csr_pem: csr, ssh_proof: proof})

    client = Certificate.from_pem!(cert_pem)
    assert Certificate.public_key(client) == PublicKey.derive(tls_key)
    assert AgentEnrollment.get_enrollment(id).status == :certificate_issued

    # Enrollment permits certificate-free HTTPS. Runtime requires the actual
    # TLS peer identity and must ignore claims from WebSocket parameters.
    anonymous = agent_connect!(endpoint)
    assert TLS.upgrade(anonymous, "&agent_id=#{agent_id}") =~ "HTTP/1.1 403"
    :ssl.close(anonymous)

    socket = agent_connect!(endpoint, cert: Certificate.to_der(client), key: ssl_key(tls_key))

    try do
      assert TLS.upgrade(socket, "&agent_id=forged") =~ "HTTP/1.1 101"

      assert [
               "1",
               "1",
               "agent:runtime",
               "phx_reply",
               %{
                 "status" => "ok",
                 "response" => %{
                   "status" => "accepted",
                   "agent_id" => ^agent_id,
                   "certificate_id" => cert_id
                 }
               }
             ] = TLS.join_runtime(socket)

      assert Repo.get!(SecretHub.Shared.Schemas.Certificate, cert_id).fingerprint == fingerprint

      assert %{"status" => "finalized"} =
               agent_request(endpoint, "POST", base <> "/finalize", token, %{
                 status: "trusted_connected"
               })
    after
      :ssl.close(socket)
    end
  end

  # Use an isolated listener and in-memory material from the same test CA as
  # the real issuer. Do not reconfigure the global Agent endpoint or dev PKI.
  defp start_agent_tls! do
    alias SecretHub.Web.AgentEndpoint

    {:ok, server} = SecretHub.Core.PKI.Issuer.issue_server_certificate("localhost", ["localhost"])
    ca = server.ca_certificate_pem |> Certificate.from_pem!() |> Certificate.to_der()

    tls = [
      cert: server.certificate_pem |> Certificate.from_pem!() |> Certificate.to_der(),
      key: ssl_key(PrivateKey.from_pem!(server.private_key_pem)),
      cacerts: [ca],
      verify: :verify_peer,
      fail_if_no_peer_cert: false
    ]

    start_supervised!(SecretHub.Core.Agents.ConnectionManager)
    start_supervised!({AgentEndpoint, server: false})

    listener =
      start_supervised!(
        {Bandit,
         plug: AgentEndpoint,
         scheme: :https,
         ip: {127, 0, 0, 1},
         port: 0,
         thousand_island_options: [transport_options: tls]}
      )

    assert {:ok, {{127, 0, 0, 1}, port}} = ThousandIsland.listener_info(listener)
    {port, ca}
  end

  defp ssl_key(key), do: {:PrivateKeyInfo, PrivateKey.to_der(key, wrap: true)}

  defp agent_connect!({port, ca}, identity \\ []) do
    opts = [
      active: false,
      mode: :binary,
      verify: :verify_peer,
      cacerts: [ca],
      server_name_indication: ~c"localhost"
    ]

    {:ok, socket} = :ssl.connect({127, 0, 0, 1}, port, identity ++ opts, 5000)
    socket
  end

  defp agent_request(endpoint, method, path, token, body \\ nil) do
    headers = if token, do: [{"Authorization", "Bearer " <> token}], else: []
    payload = if body, do: Jason.encode!(body), else: ""
    socket = agent_connect!(endpoint)

    response =
      SecretHub.Web.UnifiedAgentTLSFixture.request(socket, method, path, payload, headers)

    [head, json] = String.split(response, "\r\n\r\n", parts: 2)
    assert head =~ "HTTP/1.1 20"
    Jason.decode!(json)
  end

  defp agent_csr(fields, key) do
    subject = fields["subject"]

    uris =
      for uri <- fields["san"]["uri"] || [], do: {:uniformResourceIdentifier, to_charlist(uri)}

    dns = for name <- fields["san"]["dns"] || [], do: {:dNSName, to_charlist(name)}

    X509.CSR.new(key, [{"O", subject["O"]}, {"CN", subject["CN"]}],
      extension_request: [
        Extension.subject_alt_name(uris ++ dns),
        Extension.key_usage([:digitalSignature]),
        Extension.ext_key_usage([:clientAuth])
      ]
    )
    |> X509.CSR.to_pem()
  end

  test "signed SSH identity approval and retirement change runtime key lookup", c do
    alias SecretHub.Core.SSH
    alias SecretHub.Shared.Schemas
    alias SecretHub.Shared.SSH.Key

    unseal!()
    c = c |> register(false, ~w(inbox.read access.read ssh.approve ssh.retire)) |> activate()
    now = DateTime.utc_now(:second)
    id = "ssh-lab"

    cert =
      Repo.insert!(%Schemas.Certificate{
        serial_number: Ecto.UUID.generate(),
        fingerprint: Ecto.UUID.generate(),
        certificate_pem: "fixture",
        subject: id,
        issuer: "fixture",
        common_name: id,
        cert_type: :agent_client,
        entity_type: "agent",
        entity_id: id,
        valid_from: DateTime.add(now, -60),
        valid_until: DateTime.add(now, 3600)
      })

    Repo.insert!(%Schemas.Agent{
      agent_id: id,
      name: id,
      status: :trusted_connected,
      certificate_id: cert.id,
      runtime_capabilities: ~w(ssh_signing_v1 ssh_lookup_v1)
    })

    principal = %{agent_id: id, certificate_id: cert.id}
    {:ok, key} = Key.generate("ed25519")
    {:ok, host} = Key.generate("ed25519")

    {:ok, %{revision: revision}} =
      SSH.runtime_operation(principal, "identity_report", %{
        "uid" => 1000,
        "username" => "ops",
        "generation" => 1,
        "public_key" => key.public.public_line
      })

    [identity] = SSH.snapshot().identities

    {:ok, _} =
      SSH.apply_changes(
        [
          %{
            "op" => "endpoint_upsert",
            "agent_id" => id,
            "approved" => true,
            "aliases" => ["ssh.lab"],
            "port" => 22,
            "host_keys" => [host.public.public_line]
          },
          %{
            "op" => "rule_upsert",
            "effect" => "allow",
            "source_kind" => "identity",
            "source_id" => identity.id,
            "destination_kind" => "endpoint",
            "destination_id" => id,
            "destination_user" => "deploy"
          }
        ],
        revision
      )

    assert %{"items" => [pending]} = data(get_api(c, "requests?kind=ssh"))
    assert pending == data(get_api(c, "requests/ssh/" <> identity.id))
    assert pending["state"] == "pending"
    assert pending["allowed_actions"] == ["ssh.approve"]
    assert ["Fingerprint", key.public.fingerprint] in pending["facts"]
    assert ["Gained", "1"] in pending["facts"]
    refute Jason.encode!(pending) =~ key.public.public_line
    assert %{"result" => "approved"} = complete(c, pending, "ssh.approve")
    assert get_api(c, "requests/ssh/" <> identity.id).status == 404
    lookup = %{"username" => "deploy", "key" => key.public.encoded}
    assert {:ok, %{lines: [_]}} = SSH.runtime_operation(principal, "authorized_keys", lookup)

    assert %{"items" => [active]} = data(get_api(c, "access?kind=ssh"))
    assert active == data(get_api(c, "access/ssh/" <> identity.id))
    assert active["state"] == "active"
    assert active["allowed_actions"] == ["ssh.retire"]
    assert ["Lost", "1"] in active["facts"]
    assert %{"result" => "retired"} = complete(c, active, "ssh.retire")
    assert get_api(c, "access/ssh/" <> identity.id).status == 404
    assert {:ok, %{lines: []}} = SSH.runtime_operation(principal, "authorized_keys", lookup)
  end

  defp new_enrollment do
    {:RSAPrivateKey, _, n, e, _, _, _, _, _, _, _} =
      :public_key.generate_key({:rsa, 2048, 65_537})

    public = {:RSAPublicKey, n, e}

    AgentEnrollment.create_pending(
      %{
        hostname: "operator-agent",
        machine_id: "test-01",
        ssh_host_key_algorithm: "rsa",
        ssh_host_key_fingerprint: CSR.ssh_fingerprint(public),
        ssh_host_public_key:
          :ssh_file.encode([{public, []}], :openssh_key) |> IO.iodata_to_binary() |> String.trim()
      },
      "192.0.2.18"
    )
  end

  defp command(row, action, opts \\ %{}) do
    %{
      action: action,
      client_operation_id: Ecto.UUID.generate(),
      target: %{id: row["id"], kind: row["kind"]},
      expected_revision: %{revision: row["revision"]},
      options: opts
    }
  end

  defp complete(c, row, action) do
    decision = post_api(c, "challenges", command(row, action)) |> data() |> signed(c.ka)
    post_api(c, "decisions", decision) |> data()
  end

  defp unseal! do
    {:ok, [share]} = SealState.initialize(1, 1)
    {:ok, %{sealed: false}} = SealState.unseal(share)
  end

  defp pause_contribution(
         %{owner: test, ref: ref},
         {:in, {:"$gen_call", _, %SealState.OperatorContribution{}}},
         _
       ) do
    send(test, {:accepted, ref})

    receive do
      {:resume, ^ref} -> :done
    after
      5_000 -> :done
    end
  end

  defp pause_contribution(state, _, _), do: state

  defp proof(invite, kt, ka) do
    info = Jason.decode!(invite.source)

    common = %{
      environment_id: info["environment_id"],
      pair_id: invite.pair_id,
      nonce: info["nonce"],
      device_label: "testPhone"
    }

    ka_der = PublicKey.to_der(PublicKey.derive(ka))

    claims =
      Map.merge(common, %{
        v: 1,
        kt_sha256: Proof.hex(PublicKey.to_der(PublicKey.derive(kt))),
        ka_sha256: Proof.hex(ka_der),
        invitation_sha256: Proof.hex(invite.source)
      })

    head = Proof.segment(%{alg: "ES256", typ: "sh-pair-v1+jws"})
    csr = X509.CSR.new(kt, "/CN=SecretHub Operator") |> X509.CSR.to_der()

    Jason.encode!(
      Map.merge(common, %{
        ka_spki_der: Base.encode64(ka_der),
        kt_csr_der: Base.encode64(csr),
        proof: sign(head <> "." <> Proof.segment(claims), ka)
      })
    )
  end

  defp sign(bytes, key) do
    {_, r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", :public_key.sign(bytes, :sha256, key))
    bytes <> "." <> Proof.url(<<r::256, s::256>>)
  end

  defp signed(m, key) do
    %{
      challenge_id: m["challenge_id"],
      compact_jws: sign(m["protected_b64"] <> "." <> m["payload_b64"], key)
    }
  end

  defp register(c, allow, grants \\ []) do
    assert {:ok, k} = Enrollment.review(c.config, c.pair, c.req)

    assert {:ok, response} =
             Enrollment.register(c.config, c.pair, c.req, c.leaf, %{
               kt: k.kt_sha256,
               ka: k.key_id,
               allow: allow,
               grants: grants
             })

    assert response.leaf_sha256 == c.hash
    Map.put(c, :id, response.device_id)
  end

  defp activation(c),
    do: %{
      action: "device.activate",
      client_operation_id: Ecto.UUID.generate(),
      target: %{kind: "device", id: c.id},
      expected_revision: %{device_version: 1},
      options: %{}
    }

  defp activate(c) do
    c = bootstrap(c, "pending")
    proof = post_api(c, "challenges", activation(c)) |> data() |> signed(c.ka)
    assert data(post_api(c, "decisions", proof))["result"] == "activated"
    bootstrap(c, "active")
  end

  defp contribution(c, share) do
    s = get_api(c, "status") |> data()
    assert is_binary(s["share_generation"])
    salt = :crypto.strong_rand_bytes(32)
    value = Shamir.encode_share(share)
    id = Ecto.UUID.generate()

    req = %{
      action: "vault.contribute",
      client_operation_id: id,
      target: %{kind: "vault", id: "main"},
      expected_revision: Map.take(s, ["epoch", "revision"]),
      options: %{},
      input_commitment: Proof.url(Proof.sha("sh-v1/vault.contribute/" <> salt <> value))
    }

    signature = post_api(c, "challenges", req) |> data() |> signed(c.ka)
    {id, Map.put(signature, :secret_input, %{salt_b64: Proof.url(salt), value: value})}
  end

  defp bootstrap(c, state) do
    conn = get_api(c, "bootstrap")
    b = data(conn)
    assert b["device_state"] == state
    Map.merge(c, %{cookie: conn.resp_cookies["__Host-sh_operator"].value, csrf: b["csrf_token"]})
  end

  defp data(conn), do: json_response(conn, 200)["data"]

  defp get_api(c, path), do: dispatch_api(Plug.Test.conn(:get, "/operator/v1/" <> path), c)

  defp post_api(c, path, params) do
    Plug.Test.conn(:post, "/operator/v1/" <> path, Jason.encode!(params))
    |> put_req_header("content-type", "application/json")
    |> put_req_header("x-csrf-token", c.csrf)
    |> Plug.Test.put_req_cookie("__Host-sh_operator", c.cookie)
    |> dispatch_api(c)
  end

  defp dispatch_api(conn, c) do
    conn
    |> Map.put(:remote_ip, {127, 0, 0, 1})
    |> put_req_header("x-sh-verified-leaf", c.hash)
    |> put_req_header("x-sh-operator-proxy", c.proxy)
    |> OperatorEndpoint.call(OperatorEndpoint.init([]))
  end

  defp wait_loaded(0), do: flunk("Vault failed to load")

  defp wait_loaded(n) do
    if SealState.status().state == :loading do
      Process.sleep(5)
      wait_loaded(n - 1)
    end
  end
end
