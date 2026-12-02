defmodule SecretHub.Web.KubernetesBindingControllerTest do
  use SecretHub.Web.ConnCase, async: false

  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.{Agent, KubernetesCluster, Policy}

  @base "/admin/api/kubernetes"

  test "management ingress refuses external peers and requires CSRF for binding writes" do
    path = @base <> "/clusters"
    attrs = %{"id" => Ecto.UUID.generate(), "name" => "test"}

    conn =
      build_conn()
      |> Map.put(:remote_ip, {203, 0, 113, 12})
      |> post(path, attrs)

    assert conn.status == 403

    assert_raise Plug.CSRFProtection.InvalidCSRFTokenError, fn ->
      build_conn()
      |> put_private(:plug_skip_csrf_protection, false)
      |> post(path, attrs)
    end

    refute Repo.get(KubernetesCluster, attrs["id"])
  end

  test "creates and disables reference-only bindings and creates a scoped read policy" do
    agent =
      Repo.insert!(
        Agent.changeset(%Agent{}, %{
          agent_id: "csi-operator-test",
          name: "Node Agent",
          status: :active
        })
      )

    cluster_id = Ecto.UUID.generate()
    conn = mutate(:post, "/clusters", %{"id" => cluster_id, "name" => "csi-test"})
    assert %{"data" => %{"id" => ^cluster_id, "revision" => 1}} = json_response(conn, 201)
    assert get_resp_header(conn, "cache-control") == ["no-store"]

    node = %{
      "cluster_id" => cluster_id,
      "agent_id" => agent.id,
      "node_name" => "csi-node",
      "node_uid" => "node-uid1"
    }

    conn = mutate(:post, "/nodes", node)
    assert %{"data" => %{"id" => node_id, "enabled" => true}} = json_response(conn, 201)

    conn = mutate(:post, "/nodes", %{node | "node_uid" => "node-uid2"})
    assert %{"error" => "conflict"} = json_response(conn, 409)

    conn = mutate(:patch, "/nodes/#{node_id}", %{"enabled" => false})
    assert %{"data" => %{"enabled" => false, "revision" => 2}} = json_response(conn, 200)

    workload = %{
      "cluster_id" => cluster_id,
      "namespace" => "test",
      "service_account_name" => "consumer",
      "service_account_uid" => "account-uid1"
    }

    conn = mutate(:post, "/workloads", Map.put(workload, "token", "invalid-test-token"))
    assert %{"error" => "invalid_request"} = json_response(conn, 422)
    refute conn.resp_body =~ "invalid-test-token"

    conn = mutate(:post, "/workloads", workload)

    assert %{"data" => %{"id" => workload_id, "policy_subject" => subject}} =
             json_response(conn, 201)

    assert subject == "kubernetes_workload:" <> workload_id

    conn = get(build_conn(), @base <> "/workloads/#{workload_id}")
    assert %{"data" => %{"id" => ^workload_id, "enabled" => true}} = json_response(conn, 200)

    conn =
      mutate(:post, "/workloads/#{workload_id}/policies", %{
        "name" => "csi-operator-test",
        "allowed_secrets" => ["test.csi.*"]
      })

    assert %{"data" => %{"id" => policy_id, "entity_bindings" => [^subject]}} =
             json_response(conn, 201)

    assert Repo.get!(Policy, policy_id).policy_document["allowed_operations"] == ["read"]
  end

  defp mutate(method, path, params) do
    conn = get(build_conn(), "/v1/sys/csrf-token")
    %{"csrf_token" => csrf} = json_response(conn, 200)

    conn
    |> recycle()
    |> put_private(:plug_skip_csrf_protection, false)
    |> put_req_header("x-csrf-token", csrf)
    |> dispatch(@endpoint, method, @base <> path, params)
  end
end
