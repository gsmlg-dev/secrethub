defmodule SecretHub.Agent.Kubernetes.VerifierTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.Kubernetes.{Profile, Verifier}
  alias SecretHub.Shared.Kubernetes.Projection

  @now ~U[2026-12-01 00:00:00Z]
  @jwt_expiry ~U[2026-12-01 00:01:00Z]
  @envelope_expiry ~U[2026-12-01 00:00:20Z]
  @cluster_id "9df3a278-4c51-4e7f-a4d2-71a9346b368a"
  @review_path "/apis/authentication.k8s.io/v1/tokenreviews"
  @pod_path "/api/v1/namespaces/demo/pods/client"
  @sa_path "/api/v1/namespaces/demo/serviceaccounts/reader"
  @node_path "/api/v1/nodes/node.example"
  @class_path "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/demo/secretproviderclasses/projected"
  @metadata %{
    "csi.storage.k8s.io/pod.name" => "client",
    "csi.storage.k8s.io/pod.namespace" => "demo",
    "csi.storage.k8s.io/pod.uid" => "pod-uid",
    "csi.storage.k8s.io/serviceAccount.name" => "reader",
    "secretProviderClass" => "projected"
  }
  @volume %{
    "name" => "delivery",
    "csi" => %{
      "driver" => "secrets-store.csi.k8s.io",
      "readOnly" => true,
      "volumeAttributes" => %{"secretProviderClass" => "projected"}
    }
  }
  @parameters %{
    "formatVersion" => "1",
    "objects" => """
    [{"path":"demo.application","files":[{"file":"password","format":"text","field":"password"}]}]
    """
  }

  test "reviews the exact token and checks all live resources on every verification" do
    token = fixture_token()
    {verify, _resources} = fixture(token: token)

    expected = %{
      "cluster_id" => @cluster_id,
      "node_name" => "node.example",
      "node_uid" => "node-uid",
      "namespace" => "demo",
      "service_account_name" => "reader",
      "service_account_uid" => "sa-uid",
      "pod_name" => "client",
      "pod_uid" => "pod-uid",
      "verified_at" => "2026-12-01T00:00:00Z",
      "expires_at" => "2026-12-01T00:00:20Z"
    }

    for _ <- 1..2 do
      assert {:ok, ^expected} = verify.()

      assert_received {:request, :post, @review_path,
                       %{
                         "apiVersion" => "authentication.k8s.io/v1",
                         "kind" => "TokenReview",
                         "spec" => %{"token" => ^token, "audiences" => ["secrethub"]}
                       }}

      for path <- [@pod_path, @sa_path, @node_path, @class_path] do
        assert_received {:request, :get, ^path, nil}
      end
    end
  end

  test "caps the assertion to 30 seconds and the reviewed JWT's own expiration" do
    {verify, _} = fixture(token_expiry: @jwt_expiry)
    assert {:ok, %{"expires_at" => "2026-12-01T00:00:30Z"}} = verify.()

    token =
      fixture_token(fn claims -> Map.put(claims, "exp", DateTime.to_unix(@envelope_expiry)) end)

    {verify, _} = fixture(token: token, token_expiry: @jwt_expiry)
    assert {:ok, %{"expires_at" => "2026-12-01T00:00:20Z"}} = verify.()
  end

  test "rejects metadata taken from another Pod before making live metadata requests" do
    metadata = Map.put(@metadata, "csi.storage.k8s.io/pod.uid", "other-pod-uid")
    {verify, _} = fixture(metadata: metadata)
    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, :get, _, _}
  end

  test "rejects missing review audience and explicit reviewer authorization failure" do
    {verify, _} =
      fixture(
        change:
          {@review_path,
           &update_in(&1, ["status"], fn status -> Map.delete(status, "audiences") end)}
      )

    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, :get, _, _}

    {verify, _} = fixture(error: {@review_path, :reviewer_unauthorized})
    assert {:error, :reviewer_unauthorized} = verify.()
    refute_received {:request, :get, _, _}
  end

  test "accepts Pod-bound claims when the review does not expose extra bound identity" do
    {verify, _} =
      fixture(
        change:
          {@review_path,
           &update_in(&1, ["status", "user"], fn user -> Map.delete(user, "extra") end)}
      )

    assert {:ok, %{"pod_uid" => "pod-uid"}} = verify.()
  end

  test "rejects disagreement between reviewed and signed token identity" do
    {verify, _} =
      fixture(
        change:
          {@review_path,
           &put_in(&1, ["status", "user", "extra", "authentication.kubernetes.io/pod-uid"], [
             "other-pod"
           ])}
      )

    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, :get, _, _}
  end

  test "rejects unbound, expired, malformed and ambiguous signed claims after review" do
    for token <- [
          fixture_token(
            &update_in(&1, ["kubernetes.io"], fn identity -> Map.delete(identity, "pod") end)
          ),
          fixture_token(&Map.put(&1, "exp", DateTime.to_unix(@now))),
          fixture_token(&Map.put(&1, "aud", ["other-audience"])),
          "fake.invalid.fake",
          duplicate_expiry_token()
        ] do
      {verify, _} = fixture(token: token)
      assert {:error, :invalid_workload} = verify.()
      assert_received {:request, :post, @review_path, %{"spec" => %{"token" => ^token}}}
      refute_received {:request, :get, _, _}
    end
  end

  test "rejects an ambiguous JWT header without using its contents to authenticate" do
    [_header, claims, signature] = String.split(fixture_token(), ".")
    header = Base.url_encode64(~s({"alg":"fixture","\\u0061lg":"fixture"}), padding: false)
    {verify, _} = fixture(token: Enum.join([header, claims, signature], "."))

    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, :get, _, _}
  end

  test "rejects an invalid or expired token transport before contacting Kubernetes" do
    {verify, _} = fixture(token_expiry: @now)
    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, _, _, _}

    {verify, _} = fixture(token: String.duplicate("a", 16 * 1024 + 1))
    assert {:error, :invalid_workload} = verify.()
    refute_received {:request, _, _, _}
  end

  test "rejects recreated resources, terminating resources and a Pod on another node" do
    for {path, field, value} <- [
          {@pod_path, ["metadata", "uid"], "new-pod-uid"},
          {@sa_path, ["metadata", "uid"], "new-sa-uid"},
          {@node_path, ["metadata", "uid"], "new-node-uid"},
          {@pod_path, ["metadata", "deletionTimestamp"], "2026-12-01T00:00:00Z"},
          {@sa_path, ["metadata", "deletionTimestamp"], "2026-12-01T00:00:00Z"},
          {@node_path, ["metadata", "deletionTimestamp"], "2026-12-01T00:00:00Z"},
          {@pod_path, ["spec", "nodeName"], "another-node.example"},
          {@pod_path, ["spec", "serviceAccountName"], "different-reader"}
        ] do
      {verify, _} = fixture(change: {path, &put_in(&1, field, value)})
      assert {:error, :invalid_workload} = verify.()
    end
  end

  test "rejects a second matching volume when its read-only or credential boundary is invalid" do
    for invalid <- [
          put_in(@volume, ["csi", "readOnly"], false),
          put_in(@volume, ["csi", "nodePublishSecretRef"], %{"name" => "native-secret"}),
          put_in(@volume, ["csi", "volumeAttributes", "inlineCredential"], "forbidden"),
          put_in(@volume, ["csi", "volumeAttributes", "objects"], "[]")
        ] do
      {verify, _} =
        fixture(change: {@pod_path, &put_in(&1, ["spec", "volumes"], [@volume, invalid])})

      assert {:error, :projection_invalid} = verify.()
    end
  end

  test "rejects missing references, forbidden class sync and conflicting live parameters" do
    {verify, _} = fixture(change: {@pod_path, &put_in(&1, ["spec", "volumes"], [])})
    assert {:error, :projection_invalid} = verify.()

    for {field, value} <- [
          {["metadata", "namespace"], "other"},
          {["metadata", "deletionTimestamp"], "2026-12-01T00:00:00Z"},
          {["spec", "secretObjects"], [%{"secretName" => "native-secret"}]},
          {["spec", "provider"], "other"},
          {["spec", "parameters", "formatVersion"], "2"}
        ] do
      {verify, _} = fixture(change: {@class_path, &put_in(&1, field, value)})
      assert {:error, :projection_invalid} = verify.()
    end
  end

  test "rejects a deleted object or unavailable reviewer without returning identity" do
    {verify, _} = fixture(error: {@pod_path, :not_found})
    assert {:error, :invalid_workload} = verify.()

    {verify, _} = fixture(error: {@class_path, :not_found})
    assert {:error, :projection_invalid} = verify.()

    {verify, _} = fixture(error: {@sa_path, :kubernetes_unavailable})
    assert {:error, :kubernetes_unavailable} = verify.()
  end

  test "does not contact a reviewer after the Mount cancellation budget expires" do
    {verify, _} = fixture(deadline: System.monotonic_time(:millisecond) - 1)
    assert {:error, :kubernetes_unavailable} = verify.()
    refute_received {:request, _, _, _}
  end

  defp fixture(opts) do
    profile =
      struct!(Profile,
        cluster_id: @cluster_id,
        node_name: "node.example",
        node_uid: "node-uid",
        audience: "secrethub",
        api_url: "https://localhost:6443",
        ca_file: "/ca",
        cert_file: "/cert",
        key_file: "/key"
      )

    resources = fixture_resources()

    resources =
      case opts[:change] do
        {path, updater} -> Map.update!(resources, path, updater)
        nil -> resources
      end

    request = fn ^profile, method, path, payload, deadline ->
      assert deadline > System.monotonic_time(:millisecond)
      send(self(), {:request, method, path, payload})

      case opts[:error] do
        {^path, error} -> {:error, error}
        _ -> {:ok, Map.fetch!(resources, path)}
      end
    end

    verify = fn ->
      {:ok, projection} = Projection.parse_parameters(@parameters)

      Verifier.verify(
        profile,
        Keyword.get(opts, :metadata, @metadata),
        Keyword.get_lazy(opts, :token, &fixture_token/0),
        Keyword.get(opts, :token_expiry, @envelope_expiry),
        projection,
        now: fn -> @now end,
        deadline: Keyword.get(opts, :deadline, System.monotonic_time(:millisecond) + 10_000),
        request: request
      )
    end

    {verify, resources}
  end

  defp fixture_token(updater \\ &Function.identity/1) do
    %{
      "sub" => "system:serviceaccount:demo:reader",
      "exp" => DateTime.to_unix(@jwt_expiry),
      "aud" => ["secrethub"],
      "kubernetes.io" => %{
        "namespace" => "demo",
        "pod" => %{"name" => "client", "uid" => "pod-uid"},
        "serviceaccount" => %{"name" => "reader", "uid" => "sa-uid"},
        "node" => %{"name" => "node.example", "uid" => "node-uid"}
      }
    }
    |> updater.()
    |> Jason.encode!()
    |> jwt_with_payload()
  end

  defp duplicate_expiry_token do
    [_, payload, _] = String.split(fixture_token(), ".")
    {:ok, claims} = Base.url_decode64(payload, padding: false)

    jwt_with_payload(
      ~s({"\\u0065xp":#{DateTime.to_unix(@jwt_expiry)},) <>
        binary_part(claims, 1, byte_size(claims) - 1)
    )
  end

  defp jwt_with_payload(payload) do
    header = Base.url_encode64(~s({"alg":"fixture"}), padding: false)
    header <> "." <> Base.url_encode64(payload, padding: false) <> ".fake"
  end

  defp fixture_resources do
    %{
      @review_path => %{
        "apiVersion" => "authentication.k8s.io/v1",
        "kind" => "TokenReview",
        "status" => %{
          "authenticated" => true,
          "audiences" => ["secrethub"],
          "user" => %{
            "username" => "system:serviceaccount:demo:reader",
            "uid" => "sa-uid",
            "extra" => %{
              "authentication.kubernetes.io/pod-name" => ["client"],
              "authentication.kubernetes.io/pod-uid" => ["pod-uid"],
              "authentication.kubernetes.io/node-name" => ["node.example"],
              "authentication.kubernetes.io/node-uid" => ["node-uid"]
            }
          }
        }
      },
      @pod_path =>
        object("v1", "Pod", "client", "pod-uid", "demo")
        |> Map.put("spec", %{
          "nodeName" => "node.example",
          "serviceAccountName" => "reader",
          "volumes" => [@volume]
        }),
      @sa_path => object("v1", "ServiceAccount", "reader", "sa-uid", "demo"),
      @node_path => object("v1", "Node", "node.example", "node-uid", nil),
      @class_path =>
        object(
          "secrets-store.csi.x-k8s.io/v1",
          "SecretProviderClass",
          "projected",
          "spc-uid",
          "demo"
        )
        |> Map.put("spec", %{"provider" => "secrethub", "parameters" => @parameters})
    }
  end

  defp object(api, kind, name, uid, namespace) do
    %{
      "apiVersion" => api,
      "kind" => kind,
      "metadata" => %{"name" => name, "uid" => uid, "namespace" => namespace}
    }
  end
end
