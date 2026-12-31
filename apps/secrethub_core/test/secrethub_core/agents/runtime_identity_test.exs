defmodule SecretHub.Core.Agents.RuntimeIdentityTest do
  use SecretHub.Core.DataCase, async: false

  alias SecretHub.Core.{Agents, Repo}
  alias SecretHub.Shared.Schemas.{Agent, Certificate}

  setup do
    id = "runtime-#{Ecto.UUID.generate()}"
    leaf = certificate!(id)

    agent =
      Repo.insert!(%Agent{
        agent_id: id,
        name: "Runtime Agent",
        status: :active,
        certificate_id: leaf.id
      })

    %{id: id, agent: agent, leaf: leaf}
  end

  test "one query resolves both records and every request rechecks revocation",
       %{id: id, agent: agent, leaf: leaf} do
    handler = make_ref()
    event = Keyword.fetch!(Repo.config(), :telemetry_prefix) ++ [:query]
    :ok = :telemetry.attach(handler, event, &__MODULE__.query/4, self())
    on_exit(fn -> :telemetry.detach(handler) end)

    assert {:ok, %Agent{} = current, %Certificate{} = presented} =
             Agents.authorized_runtime_identity(id, leaf.id)

    assert current.id == agent.id
    assert presented.id == leaf.id
    assert presented.entity_type == "agent"
    assert presented.valid_from == leaf.valid_from
    assert_received :runtime_query
    refute_received :runtime_query

    Repo.update!(change(leaf, revoked: true))
    assert {:error, :certificate_revoked} = Agents.authorize_runtime(id, leaf.id)
    refute Agents.trusted_identity_source?(id, leaf.id)
  end

  test "missing, unbound and inactive identities retain their error order",
       %{id: id, agent: agent, leaf: leaf} do
    unknown = Ecto.UUID.generate()
    other = certificate!("unrelated")

    assert {:error, :missing_certificate_id} = Agents.authorize_runtime(id, nil)
    assert {:error, :invalid_certificate_id} = Agents.authorize_runtime(id, "bad-id")
    assert {:error, :agent_not_found} = Agents.authorize_runtime("absent-#{id}", unknown)
    assert {:error, :certificate_not_found} = Agents.authorize_runtime(id, unknown)
    assert {:error, :certificate_mismatch} = Agents.authorize_runtime(id, other.id)

    Repo.update!(change(agent, status: :disconnected))
    assert {:error, :certificate_not_found} = Agents.authorize_runtime(id, unknown)
    assert {:error, :agent_not_active} = Agents.authorize_runtime(id, other.id)
    assert {:error, :agent_not_active} = Agents.authorize_runtime(id, leaf.id)
    assert Agents.trusted_identity_source?(id, leaf.id)
  end

  test "a matching certificate ID must still have the expected owner and type", %{
    id: id,
    leaf: leaf
  } do
    updated = Repo.update!(change(leaf, entity_id: "other", cert_type: :app_client))
    assert {:error, :certificate_entity_mismatch} = Agents.authorize_runtime(id, leaf.id)

    Repo.update!(change(updated, entity_id: id))
    assert {:error, :invalid_certificate_type} = Agents.authorize_runtime(id, leaf.id)
  end

  def query(_, _, _, owner) when owner == self(), do: send(owner, :runtime_query)
  def query(_, _, _, _), do: :ok

  defp certificate!(id) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    Repo.insert!(%Certificate{
      serial_number: Ecto.UUID.generate(),
      fingerprint: Ecto.UUID.generate(),
      certificate_pem: "fixture",
      subject: "fixture",
      issuer: "fixture",
      common_name: id,
      cert_type: :agent_client,
      entity_id: id,
      entity_type: "agent",
      valid_from: now,
      valid_until: DateTime.add(now, 3600)
    })
  end
end
