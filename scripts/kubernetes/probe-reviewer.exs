# Run in a separate Agent release VM against the designated fixture Node.
alias SecretHub.Agent.Kubernetes.{Client, Profile}

settings =
  case System.argv() do
    [endpoint, cluster, node, uid, ca, cert, key] ->
      %{
        api_url: endpoint,
        cluster_id: cluster,
        node_name: node,
        node_uid: uid,
        audience: "secrethub",
        ca_file: ca,
        cert_file: cert,
        key_file: key
      }

    _ ->
      raise "expected API URL, cluster ID, Node name, Node UID, CA file, reviewer certificate and key files"
  end

with {:ok, _} <- Application.ensure_all_started(:http_fetch),
     {:ok, profile} <- Profile.new(settings),
     %Profile{node_name: name, node_uid: uid} = profile,
     deadline = System.monotonic_time(:millisecond) + 5_000,
     {:ok, %{"kind" => "Node", "metadata" => %{"name" => ^name, "uid" => ^uid}}} <-
       Client.request(profile, :get, "/api/v1/nodes/" <> name, nil, deadline) do
  IO.puts(
    "PASS reviewer mTLS and authorized Node UID, http_fetch #{Application.spec(:http_fetch, :vsn)}"
  )
else
  {:error, reason} when reason in [:kubernetes_unavailable, :reviewer_unauthorized, :not_found] ->
    raise "reviewer probe failed: #{reason}"

  _ ->
    raise "reviewer probe failed to verify the configured live Node"
end
