defmodule SecretHub.Shared.OperationalSchemasTest do
  use ExUnit.Case, async: true

  alias SecretHub.Shared.Schemas.{
    Agent,
    ClientAuthAuthority,
    ClientAuthCrl,
    HostCredentialBinding
  }

  test "host credential metadata omits source fields, identifiers and credential values" do
    attrs = %{
      id: Ecto.UUID.generate(),
      namespace: "generic",
      service: "deploy",
      account: "runner",
      owner_agent_id: Ecto.UUID.generate(),
      source_kind: "reference",
      source_secret_id: Ecto.UUID.generate(),
      username_field: "private_user",
      value_field: "private_field",
      value: "private_value",
      state: "disabled",
      revision: 4
    }

    changes = HostCredentialBinding.changeset(%HostCredentialBinding{}, attrs)
    assert changes.valid?
    refute Map.has_key?(changes.changes, :value)
    metadata = changes |> Ecto.Changeset.apply_changes() |> HostCredentialBinding.metadata()

    assert metadata == %{
             "entry_id" => attrs.id,
             "namespace" => "generic",
             "service" => "deploy",
             "authority" => "",
             "account" => "runner",
             "context" => "",
             "username" => nil,
             "source_kind" => "reference",
             "state" => "disabled",
             "revision" => 4
           }
  end

  test "restored host bindings require a positive revision and bounded field selectors" do
    binding = %HostCredentialBinding{
      namespace: "git",
      service: "example.org",
      owner_agent_id: Ecto.UUID.generate(),
      source_kind: "owned",
      source_secret_id: Ecto.UUID.generate(),
      value_field: "password"
    }

    assert HostCredentialBinding.changeset(binding, %{}).valid?

    for {key, value} <- [
          revision: 0,
          revision: -1,
          namespace: "unknown",
          state: "expired",
          source_kind: "external",
          source_secret_id: nil,
          username_field: String.duplicate("x", 129),
          value_field: String.duplicate("x", 129)
        ] do
      changes = HostCredentialBinding.changeset(binding, %{key => value})
      assert Keyword.has_key?(changes.errors, key)
    end
  end

  test "fresh heartbeat alone cannot restore a suspended or revoked Agent" do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    active = %Agent{status: :active, last_heartbeat_at: now, metadata: %{"floor" => 2}}
    assert Agent.active?(active)
    refute Agent.active?(%{active | last_heartbeat_at: nil})
    stale = %{active | last_heartbeat_at: DateTime.add(now, -400)}
    assert Agent.stale_heartbeat?(stale)
    refute Agent.active?(stale)

    for change <- [
          Agent.suspend_changeset(active, "operator"),
          Agent.revoke_changeset(active, "operator")
        ] do
      updated = Ecto.Changeset.apply_changes(change)
      refute Agent.active?(updated)
      assert updated.metadata["floor"] == 2
    end
  end

  test "the client auth authority rejects an impossible renewal window" do
    attrs = %{name: "operator", default_ttl_seconds: 3600, max_ttl_seconds: 3600}
    assert ClientAuthAuthority.changeset(%ClientAuthAuthority{}, attrs).valid?

    for ttl <- [0, -1, 3601] do
      changes =
        ClientAuthAuthority.changeset(%ClientAuthAuthority{}, %{attrs | default_ttl_seconds: ttl})

      assert Keyword.has_key?(changes.errors, :default_ttl_seconds)
    end
  end

  test "CRL refresh requires an increasing update time and a canonical digest" do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    attrs = %{
      authority_id: Ecto.UUID.generate(),
      issuer_certificate_id: Ecto.UUID.generate(),
      crl_pem: "fixture",
      crl_der_sha256: String.duplicate("f", 64),
      generation: 2,
      crl_number: 3,
      this_update: now,
      next_update: DateTime.add(now, 1)
    }

    assert ClientAuthCrl.changeset(%ClientAuthCrl{}, attrs).valid?

    for {key, value} <- [
          next_update: now,
          next_update: DateTime.add(now, -1),
          crl_der_sha256: String.duplicate("F", 64),
          crl_der_sha256: String.duplicate("f", 63)
        ] do
      changes = ClientAuthCrl.changeset(%ClientAuthCrl{}, Map.put(attrs, key, value))
      assert Keyword.has_key?(changes.errors, key)
    end
  end
end
