defmodule SecretHub.Web.ExternalSignerTest do
  use SecretHub.Web.ConnCase, async: false
  alias SecretHub.Core.PKI.{CA, External, Issuer}
  alias SecretHub.Core.ExternalFixtures
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.Certificate

  @base "/admin/api/pki/external"
  @moduletag :tmp_dir

  test "admin accepts only the public profile and a separate activation confirmation", c do
    ExternalFixtures.boot(c)
    f = ExternalFixtures.root_fixture()
    raw = ExternalFixtures.public_bundle(f, 1)
    body = %{bundle: raw, fingerprint: f.fingerprint}
    assert get(c.conn, "/admin/pki/external") |> html_response(200) =~ "Offline root"

    assert %{"error" => "invalid_request"} =
             post(c.conn, @base <> "/roots", Map.put(body, :private_key, "forbidden"))
             |> json_response(422)

    assert %{"id" => root} = post(c.conn, @base <> "/roots", body) |> json_response(200)

    assert %{"id" => id, "digest" => hash} =
             post(c.conn, @base <> "/intermediate-requests", %{root_id: root})
             |> json_response(200)

    path = @base <> "/intermediate-requests/" <> id
    download = get(c.conn, path <> "/bundle")
    assert get_resp_header(download, "x-sh-bundle-sha256") == [hash]
    assert download.resp_body == get(c.conn, path <> "/bundle").resp_body
    assert hash == External.Profile.digest(download.resp_body)
    response = ExternalFixtures.reply(f, download.resp_body)

    assert %{"state" => "imported"} =
             post(c.conn, path <> "/import", %{bundle: response}) |> json_response(200)

    assert html_response(get(c.conn, "/admin/pki/external/" <> id), 200) =~ "Review issuer switch"

    assert %{"revision" => rev, "impact_sha256" => digest} =
             get(c.conn, path <> "/impact") |> json_response(200)

    payload = %{expected_revision: rev, impact_sha256: digest}

    assert %{"error" => "conflict"} =
             post(c.conn, path <> "/activate", %{payload | expected_revision: 0})
             |> json_response(409)

    assert %{"state" => "active"} =
             post(c.conn, path <> "/activate", payload) |> json_response(200)

    status = get(c.conn, @base <> "/roots")
    assert %{"mode" => "external_required"} = json_response(status, 200)
    refute status.resp_body =~ "key_ciphertext"
    assert %{"error" => "conflict"} = post(c.conn, path <> "/cancel", %{}) |> json_response(409)
  end

  test "management browser and JSON mutations require CSRF and reject query data", c do
    ExternalFixtures.boot(c)

    for path <- ["/admin/pki/external", @base <> "/roots"] do
      assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
        c.conn |> put_private(:plug_skip_csrf_protection, false) |> post(path, %{})
      end
    end

    assert get(c.conn, @base <> "/roots?unexpected=1").status == 400
    assert {:ok, %{revision: 0, mode: "legacy"}} = External.status()
  end

  test "disabled is invisible and no offline route exists on machine ingress", c do
    assert get(c.conn, @base <> "/roots").status == 404
    assert get(c.conn, "/admin/pki/external").status == 404

    for router <- [SecretHub.Web.MachineRouter] do
      refute Enum.any?(Phoenix.Router.routes(router), &String.contains?(&1.path, "/pki/external"))
    end
  end

  @cli System.get_env("SH_OFFLINE_TEST_CLI")
  if @cli do
    @tag timeout: 120_000
    test "native P-384 archive crosses into Core only as public files and revokes a live issuer",
         c do
      ExternalFixtures.boot(c)
      work = Path.join(System.tmp_dir!(), "sh-offline-" <> Ecto.UUID.generate())
      File.mkdir!(work)
      File.chmod!(work, 0o700)
      on_exit(fn -> File.rm_rf!(work) end)
      password = Base.url_encode64(:crypto.strong_rand_bytes(32))
      signer = %{work: work, archive: "-", checkpoint: "-", secret: password}
      gen = run_native(signer, "generate", "-", "-")
      [_, pin] = Regex.run(~r/Root SHA256: ([0-9a-f]{64})/, gen.summary)
      restored = run_native(gen, "restore", "-", pin)
      public = run_native(restored, "public", "-", "-")
      {:ok, root} = External.register_root(public.bytes, pin)
      {:ok, req} = External.create_request(root.id)
      {:ok, frozen} = External.bundle(req.id)
      signed = run_native(restored, "sign", frozen.bundle, req.digest)
      {:ok, %{state: "imported"}} = External.import_reply(req.id, signed.bytes)
      {:ok, review} = External.impact(req.id)

      {:ok, %{certificate_id: ca_id}} =
        External.activate(req.id, review.revision, review.impact_sha256)

      issuer = Repo.get!(Certificate, ca_id)
      root_record = Repo.get!(Certificate, issuer.issuer_id)
      assert is_nil(root_record.private_key_encrypted)
      {:ok, leaf} = Issuer.issue_server_certificate("node.test", ["node.test"])
      der = fn pem -> pem |> X509.Certificate.from_pem!() |> X509.Certificate.to_der() end

      assert {:ok, _} =
               :public_key.pkix_path_validation(
                 der.(root_record.certificate_pem),
                 [der.(issuer.certificate_pem), der.(leaf.certificate_pem)],
                 []
               )

      revoked = run_native(signed, "revoke", req.id, pin)
      {:ok, %{halted: true}} = External.update_crl(root.id, revoked.bytes)
      assert {:error, _} = Issuer.issue_server_certificate("node.test", ["node.test"])
      assert {:error, _} = CA.generate_root_ca("Forbidden", "Test")
      refute External.trusted_issuer?(ca_id)
      assert {:ok, :valid} = SecretHub.Core.Audit.verify_chain()
    end

    # stdin is the only passphrase input. Never echo an archive on failure.
    defp run_native(s, op, data, confirmation) do
      path = Path.join(s.work, Ecto.UUID.generate())

      input =
        if data == "-" do
          "-"
        else
          File.write!(path, data)
          path
        end

      archive = path <> ".archive"
      response = path <> ".public"
      args = [op, "lab", s.archive, s.checkpoint, input, confirmation, archive, response]
      port = Port.open({:spawn_executable, @cli}, [:exit_status, :binary, :use_stdio, args: args])
      Port.command(port, s.secret <> "\n")
      summary = collect(port, "")

      Map.merge(s, %{
        archive: archive,
        summary: summary,
        bytes: File.read!(response),
        checkpoint: External.Profile.digest(File.read!(archive))
      })
    end

    defp collect(port, acc) do
      receive do
        {^port, {:data, b}} -> collect(port, acc <> b)
        {^port, {:exit_status, 0}} -> acc
        {^port, {:exit_status, _}} -> flunk("offline engine rejected transfer")
      after
        30_000 -> flunk("offline engine timed out")
      end
    end
  else
    @tag skip: "Set SH_OFFLINE_TEST_CLI to the absolute path of the native test driver"
    test "native engine interoperability", do: :ok
  end
end
