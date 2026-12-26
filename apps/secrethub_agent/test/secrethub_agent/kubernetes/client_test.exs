defmodule SecretHub.Agent.Kubernetes.ClientTest do
  # Real TLS handshakes and cancellation deadlines share the VM's transport
  # workers. Run these checks without competing network fixtures.
  use ExUnit.Case, async: false

  alias SecretHub.Agent.Kubernetes.{Client, Profile}
  alias X509.Certificate.Extension

  # Concurrent BEAM test runs must not replace each other's reviewer keys and CA.
  @moduletag tmp_dir: System.pid()

  @token_review "/apis/authentication.k8s.io/v1/tokenreviews"
  @review_payload %{
    "spec" => %{"token" => "fake.fixture.signature", "audiences" => ["secrethub"]}
  }
  @json ~s({"kind":"TokenReview","status":{"authenticated":true}})

  setup_all do
    {:ok, _} = Application.ensure_all_started(:ssl)
    {:ok, _} = Application.ensure_all_started(:http_fetch)
    :ok
  end

  setup %{tmp_dir: dir} do
    on_exit(fn -> File.rm_rf!(dir) end)
  end

  test "uses the configured client certificate and trust for a real HTTPS TokenReview", %{
    tmp_dir: dir
  } do
    {server, files, reviewer_der} =
      credentials(dir, ["localhost", {:iPAddress, <<127, 0, 0, 1>>}])

    for address <- ["localhost", "127.0.0.1"] do
      {port, server_task} = start_server(server, response(201, @json))
      {:ok, profile} = Profile.new(config(address, port, files))

      assert {:ok, %{"kind" => "TokenReview", "status" => %{"authenticated" => true}}} =
               Client.request(profile, :post, @token_review, @review_payload, deadline())

      assert {:ok, ^reviewer_der, request} = Task.await(server_task)
      assert String.starts_with?(request, "POST #{@token_review} HTTP/1.1\r\n")
      assert request =~ Jason.encode!(@review_payload)
      refute String.downcase(request) =~ "authorization:"
    end
  end

  test "rejects a mismatched server hostname and an untrusted server CA", %{tmp_dir: dir} do
    {server, files, _} = credentials(dir, ["api.incorrect.test"])
    {port, server_task} = start_server(server, response(201, @json))
    {:ok, profile} = Profile.new(config("localhost", port, files))

    assert {:error, :kubernetes_unavailable} =
             Client.request(profile, :post, @token_review, @review_payload, deadline())

    assert {:error, _tls_error} = Task.await(server_task)

    other_dir = Path.join(dir, "untrusted")
    File.mkdir!(other_dir)
    {server, _, _} = credentials(other_dir, ["localhost"])
    {port, server_task} = start_server(server, response(201, @json))
    {:ok, profile} = Profile.new(config("localhost", port, files))

    assert {:error, :kubernetes_unavailable} =
             Client.request(profile, :post, @token_review, @review_payload, deadline())

    assert {:error, _tls_error} = Task.await(server_task)
  end

  test "redacts authorization failures, refuses redirects and bounds API response size", %{
    tmp_dir: dir
  } do
    {server, files, _} = loopback_credentials(dir)

    for {wire, expected} <- [
          {response(401, "undesired error body"), :reviewer_unauthorized},
          {response(403, "undesired error body"), :reviewer_unauthorized},
          {response(404, "undesired error body"), :not_found},
          {response(500, "undesired error body"), :kubernetes_unavailable},
          {"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://localhost:39173/forbidden\r\nContent-Length: 0\r\n\r\n",
           :kubernetes_unavailable},
          {"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1048577\r\n\r\n",
           :kubernetes_unavailable},
          {response(200, ~s({"kind":"TokenReview","kind":"other"})), :kubernetes_unavailable}
        ] do
      {port, server_task} = start_server(server, wire)
      {:ok, profile} = Profile.new(config("127.0.0.1", port, files))

      assert {:error, ^expected} =
               Client.request(profile, :post, @token_review, @review_payload, deadline())

      assert {:ok, _reviewer_der, _request} = Task.await(server_task)
    end
  end

  test "closes an oversized chunked response before the reviewer ends it", %{tmp_dir: dir} do
    {server, files, _} = loopback_credentials(dir)

    wire = fn socket ->
      :ok = :ssl.send(socket, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
      chunk = ["10000\r\n", String.duplicate("x", 65_536), "\r\n"]
      for _ <- 1..17, do: :ok = :ssl.send(socket, chunk)
      :ssl.recv(socket, 0, 1_500)
    end

    {port, server_task} = start_server(server, wire)
    {:ok, profile} = Profile.new(config("127.0.0.1", port, files))

    assert {:error, :kubernetes_unavailable} =
             Client.request(profile, :post, @token_review, @review_payload, deadline())

    assert {:ok, _, _, {:error, :closed}} = Task.await(server_task)
  end

  test "cancels a TokenReview transport when the Mount handler is terminated", %{tmp_dir: dir} do
    {server, files, _} = loopback_credentials(dir)
    parent = self()

    wire = fn socket ->
      send(parent, :received_token_review)
      :ssl.recv(socket, 0, 1_500)
    end

    {port, server_task} = start_server(server, wire)
    {:ok, profile} = Profile.new(config("127.0.0.1", port, files))

    mount =
      Task.async(fn ->
        Client.request(profile, :post, @token_review, @review_payload, deadline())
      end)

    assert_receive :received_token_review, 1_500
    Task.shutdown(mount, :brutal_kill)
    assert {:ok, _, _, {:error, :closed}} = Task.await(server_task)
  end

  test "loads only an explicit HTTPS origin and requires all runtime credential files", %{
    tmp_dir: dir
  } do
    {_, files, _} = credentials(dir, ["localhost"])
    config = config("localhost", 6443, files)
    assert {:ok, %{} = profile} = Profile.new(config)
    refute inspect(profile) =~ files.key_file

    for endpoint <- [
          "http://localhost",
          "https://user@localhost",
          "https://localhost/prefix",
          "https://localhost?token=x",
          "https://localhost#fragment"
        ] do
      assert {:error, :kubernetes_unavailable} = Profile.new(%{config | api_url: endpoint})
    end

    assert {:error, :kubernetes_unavailable} =
             Profile.new(%{config | key_file: Path.join(dir, "missing")})

    assert {:error, :kubernetes_unavailable} =
             Profile.new(%{config | key_file: "/nix/store/example/private.pem"})
  end

  defp config(host, port, files) do
    Map.merge(files, %{
      api_url: "https://#{host}:#{port}",
      cluster_id: "9df3a278-4c51-4e7f-a4d2-71a9346b368a",
      node_name: "node.example",
      node_uid: "node-uid",
      audience: "secrethub"
    })
  end

  # The listener binds IPv4 only. Keep DNS and hostname verification in
  # their dedicated tests above instead of racing dual-stack resolution here.
  defp loopback_credentials(dir), do: credentials(dir, [{:iPAddress, <<127, 0, 0, 1>>}])

  defp credentials(dir, names) do
    ca_key = X509.PrivateKey.new_ec(:secp256r1)
    ca = X509.Certificate.self_signed(ca_key, "/CN=Test reviewer CA", template: :root_ca)
    server_key = X509.PrivateKey.new_ec(:secp256r1)
    reviewer_key = X509.PrivateKey.new_ec(:secp256r1)

    server =
      X509.Certificate.new(X509.PublicKey.derive(server_key), "/CN=Fixture API", ca, ca_key,
        extensions: [subject_alt_name: Extension.subject_alt_name(names)]
      )

    reviewer =
      X509.Certificate.new(X509.PublicKey.derive(reviewer_key), "/CN=Test reviewer", ca, ca_key)

    files = %{
      ca_file: write_file(dir, "ca", X509.Certificate.to_pem(ca)),
      cert_file: write_file(dir, "reviewer-cert", X509.Certificate.to_pem(reviewer)),
      key_file: write_file(dir, "reviewer-key", X509.PrivateKey.to_pem(reviewer_key))
    }

    opts = [
      :binary,
      active: false,
      reuseaddr: true,
      ip: {127, 0, 0, 1},
      packet: :raw,
      versions: [:"tlsv1.3", :"tlsv1.2"],
      verify: :verify_peer,
      fail_if_no_peer_cert: true,
      cacerts: [X509.Certificate.to_der(ca)],
      cert: X509.Certificate.to_der(server),
      key: {:PrivateKeyInfo, X509.PrivateKey.to_der(server_key, wrap: true)}
    ]

    {opts, files, X509.Certificate.to_der(reviewer)}
  end

  defp write_file(dir, name, bytes) do
    path = Path.join(dir, name <> ".pem")
    File.write!(path, bytes)
    File.chmod!(path, 0o600)
    path
  end

  defp start_server(options, response) do
    {:ok, listener} = :ssl.listen(0, options)
    {:ok, {_address, port}} = :ssl.sockname(listener)
    on_exit(fn -> :ssl.close(listener) end)

    task =
      Task.async(fn ->
        with {:ok, socket} <- :ssl.transport_accept(listener, 2_000),
             {:ok, socket} <- :ssl.handshake(socket, 2_000),
             {:ok, peer} <- :ssl.peercert(socket) do
          request = read_request(socket, "")

          try do
            case response do
              respond when is_function(respond, 1) ->
                {:ok, peer, request, respond.(socket)}

              response ->
                :ok = :ssl.send(socket, response)
                {:ok, peer, request}
            end
          after
            :ssl.close(socket)
          end
        end
      end)

    {port, task}
  end

  defp read_request(socket, request) do
    with [headers, payload] <- String.split(request, "\r\n\r\n", parts: 2),
         [_, raw_length] <- Regex.run(~r/content-length: ([0-9]+)/i, headers),
         true <- byte_size(payload) >= String.to_integer(raw_length) do
      request
    else
      _ ->
        {:ok, data} = :ssl.recv(socket, 0, 2_000)
        read_request(socket, request <> data)
    end
  end

  defp response(status, body) do
    "HTTP/1.1 #{status} Fixture\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n\r\n#{body}"
  end

  defp deadline, do: System.monotonic_time(:millisecond) + 3_000
end
