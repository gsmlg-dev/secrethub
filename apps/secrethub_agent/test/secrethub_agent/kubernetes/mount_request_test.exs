defmodule SecretHub.Agent.Kubernetes.MountRequestTest do
  use ExUnit.Case, async: true

  alias SecretHub.Agent.Kubernetes.MountRequest
  alias SecretHub.Agent.Kubernetes.V1alpha1.MountRequest, as: RPC

  @reserved "csi.storage.k8s.io/serviceAccount.tokens"
  @token %{
    "secrethub" => %{
      "token" => "opaque.example.token",
      "expirationTimestamp" => "2026-12-01T13:00:00Z"
    }
  }
  @attributes %{
    "csi.storage.k8s.io/pod.name" => "reader",
    "csi.storage.k8s.io/pod.namespace" => "app",
    "csi.storage.k8s.io/pod.uid" => "opaque-pod",
    "csi.storage.k8s.io/serviceAccount.name" => "reader",
    "csi.storage.k8s.io/ephemeral" => "true",
    "secretProviderClass" => "source",
    "formatVersion" => "1",
    "objects" =>
      ~S([{"path":"test.password","files":[{"file":"password","format":"text","field":"value"}]}])
  }

  test "supports both kubelet token transports and ignores filesystem and revision hints" do
    supported = [nil, %{}, %{@reserved => Jason.encode!(@token)}]

    for secrets <- supported do
      request = %RPC{
        attributes: Jason.encode!(Map.put(@attributes, @reserved, Jason.encode!(@token))),
        secrets: Jason.encode!(secrets),
        target_path: "/invalid/provider-write-target",
        permission: "511"
      }

      assert {:ok, parsed} = MountRequest.parse(request, "secrethub")
      assert parsed.token == "opaque.example.token"
      assert [%{path: "test.password"}] = parsed.projection
      refute Map.has_key?(parsed, :target_path)
    end

    assert {:ok, _} =
             MountRequest.parse(
               %RPC{
                 attributes: Jason.encode!(@attributes),
                 secrets: Jason.encode!(List.last(supported))
               },
               "secrethub"
             )
  end

  test "rejects conflicting or duplicate token copies, inline credentials, and unknown metadata" do
    attributes = Jason.encode!(Map.put(@attributes, @reserved, Jason.encode!(@token)))

    for secrets <- [
          ~S({"secret":"fake"}),
          Jason.encode!(%{
            @reserved => Jason.encode!(put_in(@token["secrethub"]["token"], "other.token.here"))
          }),
          Jason.encode!(%{
            @reserved =>
              ~S({"secrethub":{"token":"a","token":"b","expirationTimestamp":"2026-12-01T13:00:00Z"}})
          })
        ] do
      assert {:error, :invalid_workload} =
               MountRequest.parse(%RPC{attributes: attributes, secrets: secrets}, "secrethub")
    end

    assert {:error, :projection_invalid} =
             MountRequest.parse(
               %RPC{
                 attributes: Jason.encode!(Map.put(@attributes, "password", "fake")),
                 secrets: "null"
               },
               "secrethub"
             )
  end
end
