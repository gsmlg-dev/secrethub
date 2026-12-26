defmodule SecretHub.Web.OperatorPairingTest do
  use SecretHub.Web.ConnCase, async: false
  alias SecretHub.Core.Agents.Enrollment, as: AgentEnrollment
  alias SecretHub.Core.Auth.{AppRole, CliAccess}
  alias SecretHub.Core.Operator.{Authorizations, Enrollment, Operation, Proof}
  alias SecretHub.Core.PKI.{CA, CSR}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Shamir
  alias SecretHub.Web.OperatorEndpoint
  alias X509.{Certificate, PrivateKey, PublicKey}
  alias X509.Certificate.Extension
  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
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

    start_supervised!({OperatorEndpoint, server: false, operator: config})
    start_supervised!({SealState, operator_node_ref: "node1"})
    wait_loaded(100)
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

    assert post(ctx.conn, "/admin/operator-devices", %{"action" => "invite"})
           |> html_response(200) =~ "Verification code"

    assert post(ctx.conn, "/admin/operator-devices", %{
             "action" => "review",
             "pair_id" => ctx.pair,
             "request" => ctx.req
           })
           |> html_response(200) =~ "Both fingerprints"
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

  test "offline Agent reads never perform cleanup, mobile approval leaves CSR with agent", c do
    unseal!()
    c = c |> register(false, ~w(inbox.read agent.decide)) |> activate()

    {:ok, _} =
      CA.generate_root_ca("Mobile Test CA", "SecretHub Test", key_size: 2048)

    {:ok, %{enrollment: e, pending_token: token}} = new_enrollment()
    stale = DateTime.add(DateTime.utc_now(:second), -120)
    Repo.update!(Ecto.Changeset.change(e, updated_at: stale))
    assert data(get_api(c, "requests?kind=agent"))["items"] == []
    assert AgentEnrollment.get_enrollment(e.id)
    {:ok, _} = AgentEnrollment.status(e.id, token)
    row = data(get_api(c, "requests/agent/" <> e.id))
    assert %{"result" => "approved_waiting_for_csr"} = complete(c, row, "agent.approve")

    assert {:ok, %{status: :approved_waiting_for_csr, required_csr_fields: fields}} =
             AgentEnrollment.status(e.id, token)

    assert is_binary(fields["challenge"])
    assert {:error, :invalid_status} = AgentEnrollment.reject(e.id, "admin")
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
