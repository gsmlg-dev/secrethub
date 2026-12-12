defmodule SecretHub.Web.OpenVPNManagementTest do
  use SecretHub.Web.ConnCase, async: false

  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  alias SecretHub.Core.OpenVPN
  alias SecretHub.Core.OpenVPN.PKI
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Core.VaultTestHelpers
  alias X509.{Certificate, CRL, PrivateKey}

  @manager "/admin/openvpn"
  @profile "/admin/openvpn/clients/test-client/profile"
  @import_paths [
    "/admin/api/openvpn/authority/import",
    "/admin/api/openvpn/clients/import"
  ]

  test "the management page accepts an endpoint for a new authority", %{conn: conn} do
    unseal_vault!()
    {:ok, view, html} = live(conn, @manager)

    assert html =~ "OpenVPN"

    assert has_element?(
             view,
             "#openvpn-authority-initialize input[name='authority[server_name]']"
           )

    assert has_element?(view, "#openvpn-authority-initialize input[name='authority[port]']")
    refute has_element?(view, "#openvpn-client-issue")

    view
    |> form("#openvpn-authority-initialize", %{
      "authority" => %{"server_name" => "vpn.example.test", "port" => "65536"}
    })
    |> render_submit()

    assert has_element?(view, "#flash-error", "Enter a valid server name and UDP port.")
    refute OpenVPN.status().configured

    view
    |> form("#openvpn-authority-initialize", %{
      "authority" => %{"server_name" => "vpn.example.test", "port" => "1194"}
    })
    |> render_submit()

    assert has_element?(view, "#flash-info", "OpenVPN authority initialized.")
    assert %{configured: true, server_name: "vpn.example.test", port: 1194} = OpenVPN.status()
  end

  test "initializes a fresh authority at the declared endpoint and exports a client", %{
    conn: conn
  } do
    previous = Application.fetch_env(:secrethub_core, :openvpn_endpoint)

    Application.put_env(:secrethub_core, :openvpn_endpoint, %{
      server_name: "vpn.example.test",
      port: 1294
    })

    on_exit(fn ->
      case previous do
        {:ok, endpoint} -> Application.put_env(:secrethub_core, :openvpn_endpoint, endpoint)
        :error -> Application.delete_env(:secrethub_core, :openvpn_endpoint)
      end
    end)

    {:ok, view, _html} = live(conn, @manager)
    assert has_element?(view, "#openvpn-authority-initialize", "vpn.example.test:1294")

    refute has_element?(
             view,
             "#openvpn-authority-initialize input[name='authority[server_name]']"
           )

    unseal_vault!()

    for path <- @import_paths do
      conn = management_post(path, %{})
      assert json_response(conn, 403) == %{"error" => "import_disabled"}
    end

    view |> form("#openvpn-authority-initialize") |> render_submit()
    assert has_element?(view, "#flash-info", "OpenVPN authority initialized.")

    assert %{
             configured: true,
             server_name: "vpn.example.test",
             port: 1294,
             ca_fingerprint: fingerprint,
             crl_next_update: next_update,
             clients: []
           } = OpenVPN.status()

    assert has_element?(view, "#openvpn-ca-fingerprint", fingerprint)

    assert has_element?(
             view,
             "#openvpn-crl-next-update[datetime='#{DateTime.to_iso8601(next_update)}']"
           )

    refute has_element?(view, "#openvpn-authority-initialize")
    refute render(view) =~ "PRIVATE KEY"

    view
    |> form("#openvpn-client-issue", %{"client" => %{"name" => "test-client"}})
    |> render_submit()

    assert has_element?(view, "form[action='#{@profile}'] input[name='_csrf_token']")
    assert response(management_post(@profile), 200) =~ "remote vpn.example.test 1294"
  end

  test "an external peer cannot use the OpenVPN management, import or profile routes" do
    external_conn = %{build_conn() | remote_ip: {203, 0, 113, 12}}

    denied = get(external_conn, @manager)
    assert denied.status == 403
    refute denied.resp_body =~ "openvpn-authority-initialize"
    assert post(external_conn, @profile).status == 403

    for path <- @import_paths do
      assert post(external_conn, path).status == 403
    end
  end

  test "all import and profile writes require CSRF tokens" do
    for path <- [@profile | @import_paths] do
      assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
        build_conn()
        |> put_private(:plug_skip_csrf_protection, false)
        |> post(path)
      end
    end
  end

  test "profiles are not available through GET" do
    assert get(build_conn(), @profile).status == 404
  end

  test "import routes reject non-JSON input without reflecting it" do
    for path <- @import_paths do
      conn = post(build_conn(), path, %{"private_key" => "synthetic-web-import-key"})

      assert %{"error" => "json_required"} = json_response(conn, 415)
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      refute conn.resp_body =~ "synthetic-web-import-key"
    end
  end

  test "imports an authority and client, then issues, revokes, and downloads a replacement" do
    unseal_vault!()

    ca_key = PrivateKey.new_ec(:secp256r1)
    ca = Certificate.self_signed(ca_key, "/CN=OpenVPN Web Test CA", template: :root_ca)

    {:ok, {server_certificate, server_private_key}} =
      PKI.issue("vpn.example.test", ca, ca_key, :serverAuth)

    tls_crypt_key =
      "-----BEGIN OpenVPN Static key V1-----\n" <>
        Enum.map_join(1..16, "", fn _ ->
          Base.encode16(:crypto.strong_rand_bytes(16), case: :lower) <> "\n"
        end) <> "-----END OpenVPN Static key V1-----\n"

    authority = %{
      "ca_certificate" => Certificate.to_pem(ca),
      "ca_private_key" => PrivateKey.to_pem(ca_key),
      "server_name" => "vpn.example.test",
      "port" => 1294,
      "server_certificate" => server_certificate,
      "server_private_key" => server_private_key,
      "crl" => CRL.new([], ca, ca_key) |> CRL.to_pem(),
      "tls_crypt_key" => tls_crypt_key
    }

    import_log =
      capture_log(fn ->
        conn = management_post("/admin/api/openvpn/authority/import", authority)
        assert json_response(conn, 201) == %{"data" => %{"imported" => true}}
        assert get_resp_header(conn, "cache-control") == ["no-store"]
      end)

    refute import_log =~ "PRIVATE KEY"
    refute import_log =~ "Static key"

    {:ok, {legacy_certificate, _}} = PKI.issue("legacy-client", ca, ca_key, :clientAuth)

    conn =
      management_post("/admin/api/openvpn/clients/import", %{"certificate" => legacy_certificate})

    assert json_response(conn, 201) == %{"data" => %{"imported" => true}}
    assert get_resp_header(conn, "cache-control") == ["no-store"]

    {:ok, view, html} = live(build_conn(), @manager)

    assert html =~ "legacy-client"
    assert html =~ "vpn.example.test:1294"
    refute html =~ "PRIVATE KEY"
    refute html =~ "Static key"
    refute has_element?(view, "form[action='/admin/openvpn/clients/legacy-client/profile']")

    view
    |> form("#openvpn-client-issue", %{"client" => %{"name" => "test-client"}})
    |> render_submit()

    assert has_element?(view, "form[action='#{@profile}'] input[name='_csrf_token']")

    first = management_post(@profile)
    assert response(first, 200) =~ "remote vpn.example.test 1294"
    assert get_resp_header(first, "cache-control") == ["no-store"]

    assert get_resp_header(first, "content-disposition") == [
             ~s(attachment; filename="test-client.ovpn")
           ]

    assert first.resp_body =~ "<tls-crypt>"
    assert first.resp_body =~ "<key>"

    view
    |> element("button[phx-click='disable_client'][phx-value-name='test-client']")
    |> render_click()

    refute has_element?(view, "form[action='#{@profile}']")
    assert response(management_post(@profile), 409) == "OpenVPN profile unavailable"

    view
    |> element("button[phx-click='enable_client'][phx-value-name='test-client']")
    |> render_click()

    assert has_element?(view, "form[action='#{@profile}']")
    replacement = management_post(@profile)
    assert response(replacement, 200) =~ "remote vpn.example.test 1294"
    refute replacement.resp_body == first.resp_body
  end

  defp unseal_vault! do
    start_supervised!(SealState)
    :ok = VaultTestHelpers.await_vault_state(:not_initialized)
    {:ok, shares} = SealState.initialize(3, 2)
    for share <- Enum.take(shares, 2), do: assert({:ok, _} = SealState.unseal(share))
  end

  defp management_post(path, json \\ nil) do
    conn = get(build_conn(), "/v1/sys/csrf-token")
    %{"csrf_token" => token} = json_response(conn, 200)

    conn =
      conn
      |> recycle()
      |> put_private(:plug_skip_csrf_protection, false)
      |> put_req_header("x-csrf-token", token)

    if is_nil(json) do
      post(conn, path)
    else
      conn
      |> put_req_header("content-type", "application/json")
      |> post(path, Jason.encode!(json))
    end
  end
end
