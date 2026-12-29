defmodule SecretHub.Core.RuntimePolicyContractTest do
  use ExUnit.Case, async: true

  alias SecretHub.Core.{Policies, PolicyEvaluator, PolicyTemplates, RuntimeAuthorization}
  alias SecretHub.Shared.Schemas.Policy

  @subject "agent:11111111-2222-4333-8444-555555555555"
  @git "host-credentials.11111111-2222-4333-8444-555555555555.git.11111111-2222-4333-8444-555555555555"
  @document %{
    "version" => "1.0",
    "allowed_operations" => ["read"],
    "allowed_secrets" => ["prod.*"]
  }

  test "every runtime template is executable and preserves unrelated grants" do
    templates = PolicyTemplates.list_templates()
    assert length(templates) == 8

    for template <- templates do
      {:ok, draft} = PolicyTemplates.create_from_template(template.name, %{})
      changeset = Policy.changeset(%Policy{}, draft)
      assert changeset.valid?
      policy = Ecto.Changeset.apply_changes(changeset)
      document = policy.policy_document
      assert PolicyEvaluator.runtime_errors(document) == []

      path = document["allowed_secrets"] |> hd() |> String.replace("*", "example")
      context = context(path, template_date(document))

      assert {:allow, :policy_match} = PolicyEvaluator.evaluate_runtime(policy, context)
      assert %{result: :allow} = PolicyEvaluator.simulate(policy, context)

      for {path, operation} <- [{"other.db", "read"}, {@git, "credential_read"}] do
        independent = %Policy{
          policy_document: %{
            @document
            | "allowed_secrets" => [path],
              "allowed_operations" => [operation]
          }
        }

        assert :ok =
                 RuntimeAuthorization.authorize_with_policies(
                   [policy, independent],
                   @subject,
                   path,
                   operation
                 )
      end
    end
  end

  test "simulation and actual decisions agree on condition intersections, scope and deny" do
    policy = %Policy{
      name: "business",
      policy_document: PolicyTemplates.get_template("business_hours").policy_document,
      entity_bindings: [@subject]
    }

    inside = context("x", ~U[2026-12-28 10:10:00Z])
    sunday = context("x", ~U[2026-12-27 10:10:00Z])
    late = context("x", ~U[2026-12-28 19:10:00Z])
    assert %{result: :allow} = PolicyEvaluator.simulate(policy, inside)

    for {policy, ctx} <- [
          {policy, sunday},
          {policy, late},
          {%{policy | deny_policy: true}, inside},
          {%{policy | bindings_detached: true, entity_bindings: []}, inside}
        ] do
      assert {:deny, _} = PolicyEvaluator.evaluate_runtime(policy, ctx)
      assert %{result: :deny} = PolicyEvaluator.simulate(policy, ctx)
    end

    assert %{result: :deny} =
             PolicyEvaluator.simulate(policy, %{inside | entity_id: "application:other"})
  end

  test "invalid documents and unsupported conditions are caught before assignment" do
    for invalid <- [
          %{"version" => "vNext"},
          %{"allowed_operations" => ["read", "write"]},
          %{"allowed_operations" => []},
          %{"allowed_secrets" => []},
          %{"allowed_secrets" => ["secret/path"]},
          %{"allowed_secrets" => ["bad.***"]},
          %{"allowed_secrets" => [String.duplicate("x", 513)]},
          %{"conditions" => %{"days_of_week" => []}},
          %{"conditions" => %{"days_of_week" => ["weekday"]}},
          %{"conditions" => %{"time_of_day" => "10:00-09:00"}},
          %{"conditions" => %{"date_range" => "2027-12-02,2027-12-01"}},
          %{"conditions" => %{"ip_ranges" => ["127.0.0.1"]}},
          %{"conditions" => %{"max_ttl_seconds" => 60}},
          %{"quota" => 42}
        ] do
      assert [_ | _] = PolicyEvaluator.runtime_errors(Map.merge(@document, invalid))
    end

    assert [_ | _] = PolicyEvaluator.runtime_errors(@document, 60)

    assert {:error, _} =
             PolicyTemplates.create_from_template("dev_environment", %{
               allowed_operations: ["rotate"]
             })

    assert {:error, _} =
             PolicyTemplates.create_from_template("dev_environment", %{ip_ranges: ["127.0.0.1"]})
  end

  test "simulator cannot use untrusted inputs to hide an unavailable runtime condition" do
    for condition <- [%{"ip_ranges" => ["127.0.0.1"]}, %{"max_ttl_seconds" => 60}] do
      policy = %Policy{policy_document: Map.put(@document, "conditions", condition)}
      ctx = context("prod.db", ~U[2026-12-28 10:10:00Z])
      assert {:deny, :malformed_policy} = PolicyEvaluator.evaluate_runtime(policy, ctx)

      assert %{result: :deny} =
               PolicyEvaluator.simulate(
                 policy,
                 Map.merge(ctx, %{ip_address: "127.0.0.1", requested_ttl: 30})
               )
    end
  end

  test "inventory reports global and invalid documents without disclosing resource names" do
    global = %Policy{id: "a", policy_document: @document}
    detached = %{global | id: "b", bindings_detached: true}
    bound = %{global | id: "c", entity_bindings: [@subject]}

    invalid = %{
      bound
      | id: "d",
        policy_document: Map.put(@document, "allowed_operations", ["rotate"])
    }

    assert [
             %{id: "a", scope: :global, errors: []},
             %{id: "d", scope: :bound, errors: [_]}
           ] = rows = Policies.runtime_policy_inventory([global, detached, bound, invalid])

    refute inspect(rows) =~ "prod"
    refute inspect(rows) =~ @subject
  end

  defp context(path, timestamp),
    do: %{secret_path: path, operation: "read", entity_id: @subject, timestamp: timestamp}

  defp template_date(%{"conditions" => %{"date_range" => range}}) do
    [first, _] = String.split(range, ",")
    DateTime.new!(Date.from_iso8601!(first), ~T[10:00:00], "Etc/UTC")
  end

  defp template_date(_), do: ~U[2026-12-28 10:00:00Z]
end
