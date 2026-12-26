defmodule SecretHub.Core.Operator.Agent do
  @moduledoc "Public enrollment projections. Poll credentials, CSRs and raw metadata never cross this boundary."
  import Ecto.Query
  alias SecretHub.Core.Agents.Enrollment
  alias SecretHub.Core.PKI.RootCA
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Schemas.{Agent, AgentEnrollment, Certificate}

  def list(section, after_id, limit) do
    base = scope(section)
    page = if after_id, do: where(base, [e], e.id > ^after_id), else: base
    rows = Repo.all(from(e in page, order_by: e.id, limit: ^limit))
    ca = authority(false)
    {:ok, Enum.map(rows, &project(&1, ca))}
  end

  def fetch(section, id, lock?) do
    with {:ok, ^id} <- Ecto.UUID.cast(id),
         :ok <- serialize(id, lock?),
         %AgentEnrollment{} = row <- Repo.one(from(e in scope(section), where: e.id == ^id)) do
      {:ok, project(row, authority(lock?))}
    else
      _ -> {:error, :not_found}
    end
  end

  defp serialize(_, false), do: :ok

  defp serialize(id, true) do
    with {:ok, _} <- Enrollment.lock_pending(id), do: :ok
  end

  # Unlike the administrative cleanup task, querying the inbox never
  # deletes an offline agent. Heartbeats affect eligibility only.
  defp scope("requests") do
    now = DateTime.utc_now()
    cutoff = Enrollment.presence_cutoff()

    from(e in AgentEnrollment,
      where:
        e.status == :pending_registered and
          e.expires_at > ^now and e.updated_at >= ^cutoff
    )
  end

  defp scope("access"), do: from(e in AgentEnrollment, where: e.status != :pending_registered)

  defp authority(lock?) do
    case RootCA.active_ca() do
      {:ok, ca} ->
        if lock? do
          Repo.one(
            from(c in Certificate,
              where: c.id == ^ca.id and not c.revoked and c.valid_until > ^DateTime.utc_now(),
              lock: "FOR SHARE"
            )
          )
        else
          ca
        end

      _ ->
        nil
    end
  end

  defp project(e, ca) do
    existing = Repo.get_by(Agent, ssh_host_key_fingerprint: e.ssh_host_key_fingerprint)
    current = existing && (existing.metadata || %{})["current_enrollment_id"]
    actions = actions(e, existing, ca)

    %{
      id: e.id,
      title: e.hostname || e.id,
      state: Atom.to_string(e.status),
      facts: facts(e, existing, ca),
      actions: actions,
      expires_at: e.expires_at,
      binding:
        {e.decision_revision, existing && existing.id, current,
         existing && existing.certificate_id, ca && ca.id}
    }
  end

  defp facts(e, existing, ca) do
    [
      ["Hostname", text(e.hostname)],
      ["FQDN", text(e.fqdn)],
      ["Machine ID", text(e.machine_id)],
      ["OS", text(e.os)],
      ["Architecture", text(e.arch)],
      ["Version", text(e.agent_version)],
      ["Source IP", text(e.source_ip)],
      ["Algorithm", e.ssh_host_key_algorithm],
      ["Fingerprint", e.ssh_host_key_fingerprint],
      ["Requested", DateTime.to_iso8601(e.inserted_at)],
      ["Expires", DateTime.to_iso8601(e.expires_at)],
      ["Enrollment", registration(e, existing)],
      ["CA", if(ca, do: ca.fingerprint, else: "Unavailable")],
      ["Agent ID", text(e.agent_id || (existing && existing.agent_id))],
      ["Agent status", if(existing, do: to_string(existing.status), else: "Unregistered")],
      ["Generation", Integer.to_string(e.decision_revision)]
    ]
  end

  defp registration(%{status: :pending_registered}, nil), do: "First registration"
  defp registration(%{status: :pending_registered}, _), do: "Re-enrollment of existing host key"
  defp registration(e, _), do: Atom.to_string(e.status)

  defp actions(%{status: :pending_registered}, agent, ca) do
    if ca == nil or (agent != nil and agent.status in [:suspended, :revoked]),
      do: ["agent.reject"],
      else: ["agent.approve", "agent.reject"]
  end

  defp actions(_, _, _), do: []

  defp text(x) when x in [nil, ""], do: "—"
  defp text(x), do: x

  def apply_action(action, id, nil, actor) do
    result =
      case action do
        "agent.approve" -> Enrollment.approve(id, actor)
        "agent.reject" -> Enrollment.reject(id, actor)
      end

    with {:ok, _} <- result, do: :ok
  end
end
