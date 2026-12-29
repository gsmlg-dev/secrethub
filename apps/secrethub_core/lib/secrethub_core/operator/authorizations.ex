defmodule SecretHub.Core.Operator.Authorizations do
  @moduledoc """
  Closed projection and command set for mobile access management. Business
  state and locking remain in the original CLI, Agent, SSH and device enrollment contexts.
  """
  alias SecretHub.Core.Operator.{Agent, CLI, Enrollment, Proof, SSH, Security}
  alias SecretHub.Core.Repo
  alias SecretHub.Core.Vault.SealState

  @rights ~w(inbox.read access.read cli.decide cli.revoke agent.decide ssh.approve ssh.retire device.read device.revoke pki.read audit.read push.self)
  @actions %{
    "cli.approve" => {"requests", "cli", "cli.decide", "approved"},
    "cli.reject" => {"requests", "cli", "cli.decide", "rejected"},
    "cli.revoke" => {"access", "cli", "cli.revoke", "revoked"},
    "agent.approve" => {"requests", "agent", "agent.decide", "approved_waiting_for_csr"},
    "agent.reject" => {"requests", "agent", "agent.decide", "rejected"},
    "ssh.approve" => {"requests", "ssh", "ssh.approve", "approved"},
    "ssh.retire" => {"access", "ssh", "ssh.retire", "retired"},
    "device.revoke" => {"devices", "device", "device.revoke", "revoked"}
  }
  @sources %{"agent" => Agent, "cli" => CLI, "ssh" => SSH}
  @security %{"devices" => "device", "certificates" => "certificate", "audit" => "audit"}
  @page 20
  @unsafe ~r/[\x00-\x1f\x7f-\x9f\x{061c}\x{200b}-\x{200f}\x{feff}\x{2028}-\x{202e}\x{2066}-\x{2069}]/u
  def rights, do: @rights
  def action?(action), do: Map.has_key?(@actions, action)

  def grants(config, supplied) do
    if is_list(supplied) and Enum.all?(supplied, &(&1 in @rights)) and
         (supplied == [] or Map.get(config, :authorizations, false)) and
         ("push.self" not in supplied or
            (Map.get(config, :push_enabled, false) and "inbox.read" in supplied)) and
         Enum.all?(@actions, fn {_, {section, _, right, _}} ->
           right not in supplied or read?(supplied, section)
         end) do
      {:ok, Enum.filter(@rights, &(&1 in supplied))}
    else
      {:error, :forbidden}
    end
  end

  defp read?(caps, "requests"), do: "inbox.read" in caps
  defp read?(caps, "access"), do: "access.read" in caps
  defp read?(caps, "roles"), do: "inbox.read" in caps and "cli.decide" in caps
  defp read?(caps, "devices"), do: "device.read" in caps
  defp read?(caps, "certificates"), do: "pki.read" in caps
  defp read?(caps, "audit"), do: "audit.read" in caps
  defp read?(_, _), do: false

  defp allowed?(d, section, kind, action) do
    case @actions[action] do
      {^section, ^kind, right, _} -> read?(d.capabilities, section) and right in d.capabilities
      _ -> false
    end
  end

  defp enabled?(%{authorizations: true}, %{state: "active"}), do: true
  defp enabled?(_, _), do: false

  def snapshot do
    case SealState.operator_status() do
      %{state: :unsealed, epoch: epoch} when is_binary(epoch) -> epoch
      _ -> nil
    end
  end

  defp source(section, kind) when section in ["requests", "access"], do: @sources[kind]
  defp source("roles", "cli"), do: CLI

  defp source(section, kind) when is_map_key(@security, section) do
    if @security[section] == kind, do: Security
  end

  defp source(_, _), do: nil

  def read(config, device, {section, kind, id, cursor}) do
    source = source(section, kind)

    cond do
      not enabled?(config, device) or not read?(device.capabilities, section) ->
        {:error, :forbidden}

      source == nil ->
        {:error, :not_found}

      is_nil(snapshot()) ->
        {:error, :vault_sealed}

      id != nil ->
        with {:ok, row} <- detail(source, section, id, device.environment_id) do
          {:ok, project(row, section, kind, device)}
        end

      true ->
        scope =
          {config.origin, device.environment_id, device.id, device.device_version, section, kind}

        page(config, device, {section, kind}, source, scope, cursor)
    end
  end

  defp detail(Security, section, id, env), do: Security.fetch(section, id, env)
  defp detail(source, section, id, _), do: source.fetch(section, id, false)
  defp rows(Security, section, cursor, env), do: Security.list(section, cursor, @page + 1, env)
  defp rows(source, section, cursor, _), do: source.list(section, cursor, @page + 1)

  defp page(c, d, {section, kind}, source, scope, cursor) do
    with {:ok, after_id} <- decode(c, scope, cursor),
         {:ok, results} <- rows(source, section, after_id, d.environment_id) do
      {rows, more} = Enum.split(results, @page)

      next =
        if more != [] do
          last = List.last(rows)

          Plug.Crypto.sign(
            c.session_key,
            "operator/page/v1",
            {scope, Map.get(last, :cursor, last.id)}
          )
          |> Proof.url()
        end

      {:ok, %{items: Enum.map(rows, &project(&1, section, kind, d)), next_cursor: next}}
    end
  end

  defp decode(_, _, nil), do: {:ok, nil}

  defp decode(c, scope, token) do
    with {:ok, signed} <- Proof.unurl(token),
         {:ok, {^scope, id}} <-
           Plug.Crypto.verify(c.session_key, "operator/page/v1", signed, max_age: 600) do
      {:ok, id}
    else
      _ -> {:error, :invalid_request}
    end
  end

  defp project(row, section, kind, d) do
    actions =
      if kind == "device" and row.id == d.id,
        do: [],
        else: Enum.filter(row.actions, &allowed?(d, section, kind, &1))

    # A peer polling status must not invalidate the signed review. Only
    # read-only device rows include this volatile display field.
    row =
      case Map.pop(row, :last_status) do
        {nil, row} -> row
        {activity, row} when actions == [] -> %{row | facts: row.facts ++ [activity]}
        {_, row} -> row
      end

    result = %{
      kind: if(section == "roles", do: "role", else: kind),
      id: row.id,
      state: row.state,
      title: row.title,
      revision: Proof.hex(:erlang.term_to_binary({1, section, kind, row}, [:deterministic])),
      facts: row.facts,
      allowed_actions: actions
    }

    if displayable?(result) do
      result
    else
      %{
        result
        | state: "unavailable",
          title: row.id,
          facts: [["Review", "Web Admin"]],
          allowed_actions: []
      }
    end
  end

  defp displayable?(row) do
    safe?(row.title, 256) and length(row.facts) in 1..64 and
      Enum.all?(row.facts, fn [k, v] -> safe?(k, 64) and safe?(v, 1024) end) and
      byte_size(Jason.encode!(row)) <= 5400
  end

  defp safe?(value, max) do
    is_binary(value) and byte_size(value) in 1..max and
      String.trim(value) != "" and not Regex.match?(@unsafe, value)
  end

  # Called under the device lock for both challenge creation and acceptance.
  # The digest includes the private seal epoch without exposing it in the preview.
  def intent!(config, d, action, params, epoch) do
    {section, kind, _, _} = Map.fetch!(@actions, action)
    ensure!(enabled?(config, d) and allowed?(d, section, kind, action), :forbidden)
    ensure!(is_binary(epoch), :vault_sealed)
    target = params["target"]

    ensure!(
      is_map(target) and target["kind"] == kind and valid_id?(target["id"]),
      :invalid_request
    )

    id = target["id"]
    record = fetch_target!(section, kind, id, d)
    public = project(record, section, kind, d)
    ensure!(action in public.allowed_actions, :stale_revision)
    {role, options} = role!(action, params["options"], d)

    intent = %{
      action: action,
      target: %{id: id, kind: kind},
      expected_revision: %{revision: public.revision},
      options: options,
      preview: %{record: public, role: role}
    }

    %{intent: intent, epoch: epoch, binding: record.binding, expires_at: record.expires_at}
  end

  defp role!("cli.approve", %{"role_ref" => id, "role_revision" => rev} = opts, d)
       when map_size(opts) == 2 do
    ensure!(valid_id?(id), :invalid_request)
    role = fetch!(CLI, "roles", id) |> project("roles", "cli", d)
    ensure!(role.state == "enabled" and rev == role.revision, :stale_revision)
    {role, %{role_ref: id, role_revision: rev}}
  end

  defp role!(a, opts, _) when a != "cli.approve" and opts === %{}, do: {nil, %{}}
  defp role!(_, _, _), do: Repo.rollback(:invalid_request)

  defp valid_id?(id),
    do: is_binary(id) and Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/, id)

  defp fetch_target!("devices", "device", id, actor) do
    case Security.fetch("devices", id, actor.environment_id) do
      {:ok, row} -> row
      _ -> Repo.rollback(:stale_revision)
    end
  end

  defp fetch_target!(section, kind, id, _actor), do: fetch!(@sources[kind], section, id)

  defp fetch!(source, section, id) do
    case source.fetch(section, id, true) do
      {:ok, row} -> row
      {:error, _} -> Repo.rollback(:stale_revision)
    end
  end

  def apply!(%{intent: intent, epoch: epoch, binding: binding}, actor, trace) do
    ensure!(snapshot() == epoch, :vault_sealed)
    {_, kind, _, result} = @actions[intent.action]
    args = [intent.action, intent.target.id, intent.options[:role_ref], actor]

    outcome =
      case kind do
        "device" -> Enrollment.revoke_other!(actor, binding, trace)
        "ssh" -> apply(SSH, :apply_action, args ++ [binding])
        _ -> apply(@sources[kind], :apply_action, args)
      end

    case outcome do
      :ok -> {result, nil}
      {:ok, notify} when is_function(notify, 0) -> {result, notify}
      {:error, _} -> Repo.rollback(:stale_revision)
    end
  end

  defp ensure!(true, _), do: :ok
  defp ensure!(false, code), do: Repo.rollback(code)
end
