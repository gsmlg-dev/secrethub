defmodule SecretHub.Web.OperatorPushProviderTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  alias SecretHub.Core.Operator.Push.Provider
  alias X509.{Certificate, PrivateKey, PublicKey}
  alias X509.Certificate.Extension

  @moduletag :tmp_dir
  @package "app.gsmlg.secrethub"
  @test_token "fixture:reg-operator-test-device"
  @oauth "https://oauth2.googleapis.com/token"
  @email "fixture@mobile-test.iam.gserviceaccount.com"

  # Run the real fetch, ALPN, token signing, OAuth and error classification
  # paths. This listener uses a one-test CA with no external network access.
  defmodule Listener do
    import Plug.Conn

    def init(opts), do: opts

    def call(conn, {owner, responses}) do
      {:ok, input, conn} = read_body(conn)

      send(owner, {
        :request,
        get_http_protocol(conn),
        conn.method,
        conn.request_path,
        Map.new(conn.req_headers),
        input
      })

      {code, headers, body} =
        Agent.get_and_update(responses, fn
          [next | rest] -> {next, rest}
          [] -> {{500, [], ""}, []}
        end)

      Enum.reduce(headers, conn, fn {name, value}, acc -> put_resp_header(acc, name, value) end)
      |> send_resp(code, body)
    end
  end

  setup do
    start_supervised!(Provider.Cache)
    responses = start_supervised!({Agent, fn -> [] end})
    issuer = PrivateKey.new_ec(:secp256r1)
    ca = Certificate.self_signed(issuer, "/CN=Provider test CA", template: :root_ca)
    key = PrivateKey.new_ec(:secp256r1)

    certificate =
      Certificate.new(PublicKey.derive(key), "/CN=localhost", ca, issuer,
        template: :server,
        extensions: [subject_alt_name: Extension.subject_alt_name(["localhost"])]
      )

    tls = [
      cert: Certificate.to_der(certificate),
      key: {:PrivateKeyInfo, PrivateKey.to_der(key, wrap: true)}
    ]

    listener =
      start_supervised!(
        {Bandit,
         plug: {Listener, {self(), responses}},
         scheme: :https,
         ip: {127, 0, 0, 1},
         port: 0,
         thousand_island_options: [transport_options: tls]}
      )

    {:ok, {_, port}} = ThousandIsland.listener_info(listener)
    {:ok, server: {port, Certificate.to_der(ca)}, responses: responses, id: Ecto.UUID.generate()}
  end

  defp respond(ctx, replies) do
    queue =
      Enum.map(replies, fn
        {status, map, headers} -> {status, headers, Jason.encode!(map)}
        {status, map} -> {status, [], Jason.encode!(map)}
        code -> {code, [], ""}
      end)

    Agent.update(ctx.responses, fn _ -> queue end)
  end

  defp apns(ctx) do
    key = PrivateKey.new_ec(:secp256r1)
    path = Path.join(ctx.tmp_dir, "synthetic.p8")
    File.write!(path, PrivateKey.to_pem(key, wrap: true))

    env = %{
      "SECRET_HUB_OPERATOR_APNS_ENVIRONMENT" => "sandbox",
      "SECRET_HUB_OPERATOR_APNS_KEY_ID" => "KEY0000001",
      "SECRET_HUB_OPERATOR_APNS_TEAM_ID" => "TEAM000001",
      "SECRET_HUB_OPERATOR_APNS_KEY_FILE" => path
    }

    %{"ios" => config} = Provider.load!(&env[&1])
    {Map.put(config, :test_server, ctx.server), key, env}
  end

  defp fcm(ctx) do
    key = PrivateKey.new_rsa(2048)
    path = Path.join(ctx.tmp_dir, "fake-account.json")

    File.write!(
      path,
      Jason.encode!(%{
        type: "service_account",
        project_id: "mobile-test",
        private_key_id: String.duplicate("a", 40),
        client_email: @email,
        private_key: PrivateKey.to_pem(key, wrap: true),
        token_uri: @oauth
      })
    )

    env = %{
      "SECRET_HUB_OPERATOR_FCM_ENVIRONMENT" => "production",
      "SECRET_HUB_OPERATOR_FCM_SERVICE_ACCOUNT_FILE" => path
    }

    %{"android" => config} = Provider.load!(&env[&1])
    {Map.put(config, :test_server, ctx.server), key, env}
  end

  defp verify(key, compact, alg) do
    public = JOSE.JWK.from_key(PublicKey.derive(key))
    assert {true, claims, _} = JOSE.JWS.verify_strict(public, [alg], compact)
    [header, _, _] = String.split(compact, ".")
    {Jason.decode!(Base.url_decode64!(header, padding: false)), Jason.decode!(claims)}
  end

  test "disabled and capture stay offline, malformed references fail closed", %{id: id} do
    assert Provider.load!(fn _ -> nil end) == %{}
    assert Provider.send_notification(%{mode: :disabled}, @test_token, id) == :paused
    capture = %{mode: :capture, environment: "sandbox", pid: self()}
    assert Provider.send_notification(capture, @test_token, "not-an-event") == :permanent
    assert Provider.send_notification(capture, @test_token, id) == :ok
    assert_receive {:operator_push, ^id}
    refute_received {:request, _, _, _, _, _}
  end

  test "requires file-backed keys and fixed trusted token URI, errors are redacted", ctx do
    {config, _, env} = fcm(ctx)
    refute inspect(config) =~ "PRIVATE KEY"
    doc = config.file |> File.read!() |> Jason.decode!()

    File.write!(
      config.file,
      Jason.encode!(Map.put(doc, "token_uri", "https://untrusted.invalid"))
    )

    assert_raise ArgumentError, "operator push: invalid fcm settings or credential file", fn ->
      Provider.load!(&env[&1])
    end

    assert Provider.send_notification(config, @test_token, ctx.id) == :permanent

    {_, _, env} = apns(ctx)

    for changed <- [
          %{"SECRET_HUB_OPERATOR_APNS_KEY_FILE" => "relative.p8"},
          %{"SECRET_HUB_OPERATOR_APNS_ENVIRONMENT" => "test"},
          %{"SECRET_HUB_OPERATOR_APNS_TEAM_ID" => nil},
          %{"SECRET_HUB_OPERATOR_APNS_KEY_FILE" => config.file}
        ] do
      values = Map.merge(env, changed)

      assert_raise ArgumentError, "operator push: invalid apns settings or credential file", fn ->
        Provider.load!(&values[&1])
      end
    end

    refute_received {:request, _, _, _, _, _}
  end

  test "APNs sends one generic HTTP/2 alert with ES256, reuses bearer and rejects invalid destinations",
       ctx do
    {config, key, _} = apns(ctx)
    token = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)

    respond(ctx, [
      200,
      {410, %{reason: "Unregistered"}},
      {400, %{reason: "BadDeviceToken"}},
      {403, %{reason: "InvalidProviderToken"}},
      429,
      503
    ])

    before = System.system_time(:second)

    logs =
      capture_log(fn ->
        for result <- [
              :ok,
              :invalid_token,
              :invalid_token,
              :permanent,
              {:retry, 60},
              {:retry, 900}
            ] do
          assert Provider.send_notification(config, token, ctx.id) == result
        end
      end)

    path = "/3/device/" <> token
    assert_receive {:request, :"HTTP/2", "POST", ^path, headers, body}
    assert headers["apns-push-type"] == "alert"
    assert headers["apns-topic"] == @package
    assert headers["apns-id"] == ctx.id
    assert headers["apns-expiration"] == "0"
    assert headers["apns-priority"] == "10"
    assert "bearer " <> compact = headers["authorization"]
    {header, claims} = verify(key, compact, "ES256")
    assert header == %{"alg" => "ES256", "kid" => "KEY0000001"}
    assert claims["iss"] == "TEAM000001"
    assert claims["iat"] in before..System.system_time(:second)
    assert Jason.decode!(body) == %{"aps" => %{"alert" => alert()}, "event_id" => ctx.id}
    assert_receive {:request, _, _, _, next, _}
    assert next["authorization"] == headers["authorization"]
    refute logs =~ token
    refute logs =~ compact
    refute inspect(:sys.get_status(Provider.Cache)) =~ compact
    assert Provider.send_notification(config, "bad/token", ctx.id) == :invalid_token
  end

  test "FCM uses scoped RS256 assertion, real token exchange and exact public payload", ctx do
    {config, key, _} = fcm(ctx)
    bearer = Base.url_encode64(:crypto.strong_rand_bytes(32))
    oauth = %{token_type: "Bearer", access_token: bearer, expires_in: 3600}

    invalid = %{
      error: %{
        details: [
          %{
            "@type" => "type.googleapis.com/google.firebase.fcm.v1.FcmError",
            "errorCode" => "UNREGISTERED"
          }
        ]
      }
    }

    respond(ctx, [
      {200, oauth},
      {200, %{name: "projects/mobile-test/messages/1"}},
      {404, invalid},
      {404, %{error: %{status: "NOT_FOUND"}}},
      {429, %{}, [{"retry-after", "150"}]},
      503,
      401,
      {200, oauth},
      200
    ])

    logs =
      capture_log(fn ->
        for result <- [:ok, :invalid_token, :permanent, {:retry, 150}, :retry, :retry, :ok] do
          assert Provider.send_notification(config, @test_token, ctx.id) == result
        end
      end)

    assert_receive {:request, :"HTTP/2", "POST", "/token", headers, grant}
    assert headers["content-type"] == "application/x-www-form-urlencoded"

    assert %{"grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion" => jwt} =
             URI.decode_query(grant)

    {header, claims} = verify(key, jwt, "RS256")
    assert header["kid"] == String.duplicate("a", 40)
    assert claims["iss"] == @email
    assert claims["aud"] == @oauth
    assert claims["scope"] == "https://www.googleapis.com/auth/firebase.messaging"
    assert claims["exp"] - claims["iat"] == 3600

    for _ <- 1..6 do
      assert_receive {:request, :"HTTP/2", "POST", "/v1/projects/mobile-test/messages:send", sent,
                      body}

      assert sent["authorization"] == "Bearer " <> bearer

      assert Jason.decode!(body) == %{
               "message" => %{
                 "token" => @test_token,
                 "notification" => alert(),
                 "data" => %{"event_id" => ctx.id},
                 "android" => %{
                   "restricted_package_name" => @package,
                   "ttl" => "0s",
                   "notification" => %{"channel_id" => "secrethub_approvals"}
                 }
               }
             }
    end

    assert_receive {:request, _, _, "/token", _, _}
    assert_receive {:request, _, _, "/v1/projects/mobile-test/messages:send", _, _}
    for private <- [@test_token, bearer, jwt], do: refute(logs =~ private)
  end

  test "a destination revoked while OAuth is in flight is never submitted to FCM", ctx do
    {config, _, _} = fcm(ctx)

    respond(ctx, [
      {200, %{token_type: "Bearer", access_token: "temporary", expires_in: 3600}},
      200
    ])

    owner = self()

    resolve = fn ->
      send(owner, {:resolve, self()})

      receive do
        :revoked -> :discarded
      after
        2_000 -> {:ok, @test_token}
      end
    end

    # Hold the local token endpoint between receiving the grant and writing
    # the OAuth response. No delivery token should be read in this window.
    :ok = :sys.suspend(ctx.responses)

    task =
      try do
        task = Task.async(fn -> Provider.send_notification(config, resolve, ctx.id) end)
        assert_receive {:request, _, "POST", "/token", _, _}, 2_000
        refute_received {:resolve, _}
        send(task.pid, :revoked)
        task
      after
        :sys.resume(ctx.responses)
      end

    assert Task.await(task) == :discarded
    assert_received {:resolve, _}
    refute_received {:request, _, _, _, _, _}
  end

  test "OAuth throttling, oversized responses and redirects never expose a bearer", ctx do
    {config, _, _} = fcm(ctx)

    respond(ctx, [
      {429, %{}, [{"retry-after", "3"}]},
      {200, %{access_token: String.duplicate("x", 33_000)}},
      {307, %{}, [{"location", "/different"}]}
    ])

    logs =
      capture_log(fn ->
        assert Provider.send_notification(config, @test_token, ctx.id) == {:retry, 60}
        assert Provider.send_notification(config, @test_token, ctx.id) == :retry
        assert Provider.send_notification(config, @test_token, ctx.id) == :permanent
      end)

    refute logs =~ "stream_error"
    refute logs =~ @test_token
    for _ <- 1..3, do: assert_receive({:request, _, _, "/token", _, _})
    refute_received {:request, _, _, _, _, _}
  end

  test "APNs refreshes expired provider JWTs without disabling a healthy device", ctx do
    {config, key, _} = apns(ctx)
    token = String.duplicate("ab", 32)

    respond(ctx, [
      {403, %{reason: "ExpiredProviderToken"}},
      200,
      {429, %{reason: "TooManyProviderTokenUpdates"}}
    ])

    assert Provider.send_notification(config, token, ctx.id) == :retry
    assert Provider.send_notification(config, token, ctx.id) == :ok
    assert Provider.send_notification(config, token, ctx.id) == {:retry, 1200}

    for _ <- 1..2 do
      assert_receive {:request, _, _, _, %{"authorization" => "bearer " <> jwt}, _}
      verify(key, jwt, "ES256")
    end
  end

  defp alert,
    do: %{"title" => "SecretHub", "body" => "Open SecretHub to review pending requests."}
end
