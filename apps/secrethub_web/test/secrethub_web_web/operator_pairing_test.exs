defmodule SecretHub.Web.OperatorPairingTest do
  use SecretHub.Web.ConnCase, async: false
  alias SecretHub.Core.Operator.{Enrollment, Operation, Proof}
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

  defp register(c, allow) do
    assert {:ok, k} = Enrollment.review(c.config, c.pair, c.req)

    assert {:ok, response} =
             Enrollment.register(c.config, c.pair, c.req, c.leaf, %{
               kt: k.kt_sha256,
               ka: k.key_id,
               allow: allow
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
