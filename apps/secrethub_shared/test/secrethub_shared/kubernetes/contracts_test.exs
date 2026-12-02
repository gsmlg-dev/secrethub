defmodule SecretHub.Shared.Kubernetes.ContractsTest do
  use ExUnit.Case, async: true

  alias SecretHub.Shared.Kubernetes.{StrictJSON, WorkloadRequest}

  @now ~U[2026-12-01 12:00:00Z]
  @request %{
    "path" => "test.credentials",
    "cluster_id" => "0b219205-dfb4-4bba-a7ab-baec66682233",
    "node_name" => "node-1.internal",
    "node_uid" => "opaque-node",
    "namespace" => "application",
    "service_account_name" => "reader.v1",
    "service_account_uid" => "opaque-sa",
    "pod_name" => "reader-6bbc",
    "pod_uid" => "opaque-pod",
    "verified_at" => "2026-12-01T11:59:59Z",
    "expires_at" => "2026-12-01T12:00:29Z",
    "audit_request_id" => "7e0ba8fe-5641-4f09-8ea1-06d2af830c1e",
    "audit_attempt_id" => "401c603d-e68d-4358-8dcc-97376b09dd7d"
  }

  test "authenticates a bounded typed assertion without accepting any caller identity or hints" do
    assert {:ok, %{pod_uid: "opaque-pod", expires_at: ~U[2026-12-01 12:00:29Z]}} =
             WorkloadRequest.validate(@request, @now)

    for override <- [
          %{"agent_id" => "my-agent"},
          %{"known_revision" => 1},
          %{"token" => "opaque"},
          %{"path" => "test/credentials"},
          %{"namespace" => "Bad"},
          %{"pod_uid" => "opaque\nuid"},
          %{"node_name" => "node..internal"},
          %{"expires_at" => "2026-12-01T12:00:00Z"},
          %{"expires_at" => "2026-12-01T12:00:29.001Z"},
          %{"verified_at" => "2026-12-01T12:00:05.001Z"}
        ] do
      assert {:error, :invalid_workload} =
               WorkloadRequest.validate(Map.merge(@request, override), @now)
    end
  end

  test "rejects nested duplicate JSON keys after JSON escape normalization" do
    assert {:error, :invalid_json} = StrictJSON.decode(~S({"a":[{"field":1,"f\u0069eld":2}]}))
    assert {:error, :invalid_json} = StrictJSON.decode(~S({"a": 1}), 2)

    assert {:ok, %{"a" => [%{"field" => 1}, %{"field" => 2}]}} =
             StrictJSON.decode(~S({"a":[{"field":1},{"field":2}]}))
  end
end
