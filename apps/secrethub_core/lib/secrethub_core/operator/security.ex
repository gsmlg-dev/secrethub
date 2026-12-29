defmodule SecretHub.Core.Operator.Security do
  @moduledoc """
  Inventory projections and operator change timeline. Select public columns in
  SQL. Never load private key material, full audit details or pending proofs.
  """
  import Ecto.Query

  alias SecretHub.Core.Operator.Device
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.{AuditLog, Certificate}

  @events ~w(operator.registered operator.activated operator.revoked operator.contribution operator.push.bind operator.push.unbind
    operator.agent.approve operator.agent.reject operator.cli.approve operator.cli.reject
    operator.cli.revoke operator.ssh.approve operator.ssh.retire operator.device.revoke)
  @device_fields ~w(id label state environment_id device_version not_before not_after issuer_sha256 leaf_sha256 capabilities)a
  @ca_fields ~w(id common_name cert_type fingerprint canonical_fingerprint valid_from valid_until revoked)a

  def list(section, cursor, limit, env) do
    rows =
      scope(section, env)
      |> after_cursor(section, cursor)
      |> limit(^limit)
      |> Repo.all()
      |> Enum.map(&project(section, &1))

    {:ok, rows}
  end

  def fetch(section, id, env) do
    with {:ok, ^id} <- Ecto.UUID.cast(id),
         row when not is_nil(row) <- scope(section, env) |> by_id(section, id) |> Repo.one() do
      {:ok, project(section, row)}
    else
      _ -> {:error, :not_found}
    end
  end

  defp after_cursor(query, _, nil), do: query
  defp after_cursor(query, "audit", seq), do: where(query, [a], a.sequence_number < ^seq)
  defp after_cursor(query, _, id), do: where(query, [r], r.id > ^id)

  defp by_id(query, "audit", id), do: where(query, [a], a.event_id == ^id)
  defp by_id(query, _, id), do: where(query, [r], r.id == ^id)

  defp scope("devices", env) do
    last_read =
      from(a in AuditLog,
        where:
          a.actor_type == "operator_device" and
            a.actor_id == fragment("?::text", parent_as(:device).id) and
            a.event_type in ["operator.bootstrap", "operator.status"],
        select: max(a.timestamp)
      )

    from(d in Device,
      as: :device,
      where: d.environment_id == ^env,
      order_by: d.id,
      select: {map(d, @device_fields), subquery(last_read)}
    )
  end

  defp scope("certificates", _) do
    from(c in Certificate,
      where: c.cert_type in [:root_ca, :intermediate_ca],
      order_by: c.id,
      select: map(c, @ca_fields)
    )
  end

  defp scope("audit", env) do
    from(a in AuditLog,
      join: d in Device,
      on: a.actor_id == fragment("?::text", d.id),
      where:
        d.environment_id == ^env and a.actor_type == "operator_device" and
          a.event_type in @events and a.access_granted == true,
      order_by: [desc: a.sequence_number],
      select: map(a, [:event_id, :event_type, :actor_id, :timestamp, :sequence_number])
    )
  end

  defp project("devices", {d, last}) do
    %{
      id: d.id,
      title: d.label,
      state: d.state,
      binding: Map.take(d, [:id, :environment_id, :device_version]),
      expires_at: nil,
      last_status: ["Last status check", iso(last)],
      actions: if(d.state == "active", do: ["device.revoke"], else: []),
      facts: [
        ["Device ID", d.id],
        ["Permissions", Enum.join(d.capabilities, ", ")],
        ["Client certificate", d.leaf_sha256],
        ["Client issuer", d.issuer_sha256],
        ["Valid from", iso(d.not_before)],
        ["Expires", iso(d.not_after)]
      ]
    }
  end

  defp project("certificates", ca) do
    %{
      id: ca.id,
      title: ca.common_name,
      state: validity(ca),
      actions: [],
      facts: [
        ["CA type", Atom.to_string(ca.cert_type)],
        ["Fingerprint", ca.canonical_fingerprint || ca.fingerprint],
        ["Valid from", iso(ca.valid_from)],
        ["Expires", iso(ca.valid_until)]
      ]
    }
  end

  defp project("audit", event) do
    %{
      id: event.event_id,
      cursor: event.sequence_number,
      title: event.event_type,
      state: "recorded",
      actions: [],
      facts: [
        ["Recorded at", iso(event.timestamp)],
        ["Device ID", event.actor_id]
      ]
    }
  end

  defp validity(%{revoked: true}), do: "revoked"

  defp validity(ca) do
    now = DateTime.utc_now()

    cond do
      DateTime.before?(now, ca.valid_from) -> "not_yet_valid"
      DateTime.before?(now, ca.valid_until) -> "valid"
      true -> "expired"
    end
  end

  defp iso(nil), do: "—"
  defp iso(time), do: DateTime.to_iso8601(time)
end
