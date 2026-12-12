defmodule SecretHub.Web.SSHAccess.Access do
  @moduledoc "Access tab: identity × destination matrix and typed group drawer."
  use Phoenix.Component
  use DuskmoonPhoenix.Component

  import SecretHub.Web.CoreComponents, only: [data_grid_frame: 1]
  alias SecretHub.Core.SSH.Evaluator

  @rule_fields ~w(id effect enabled source_kind source_id destination_kind destination_id destination_user starts_at ends_at)a

  attr :inventory, :map, required: true
  attr :editing_group, :map, default: nil

  def tab(assigns) do
    assigns =
      assign(assigns,
        rows: rows(assigns.inventory),
        columns: columns(assigns.inventory),
        now: DateTime.utc_now()
      )

    ~H"""
    <div id="access-tab" class="space-y-6">
      <.dm_card id="ssh-matrix">
        <:title>
          <span class="flex justify-between w-full">
            <span>Access</span>
            <span class="flex gap-2">
              <.dm_btn
                id="new-identity-group"
                size="sm"
                variant="ghost"
                phx-click="group_new"
                phx-value-kind="identity"
              >
                + Identity group
              </.dm_btn>
              <.dm_btn
                id="new-host-group"
                size="sm"
                variant="ghost"
                phx-click="group_new"
                phx-value-kind="host"
              >
                + Host group
              </.dm_btn>
            </span>
          </span>
        </:title>
        <p :if={@rows == [] or @columns == []} class="text-sm text-on-surface-variant">
          Access needs at least one identity and one trusted endpoint or host group.
        </p>
        <.data_grid_frame
          :if={@rows != [] and @columns != []}
          id="ssh-access-grid"
          label="SSH identity and destination access"
        >
          <table class="table table-hover w-full">
            <thead>
              <tr>
                <th scope="col">Identity \ Destination</th>
                <th :for={{_kind, _id, label} <- @columns} scope="col">{label}</th>
              </tr>
            </thead>
            <tbody>
              <tr :for={{row_kind, row_id, row_label} <- @rows}>
                <th scope="row">{row_label}</th>
                <td :for={{col_kind, col_id, _} <- @columns} class="align-top">
                  <.cell
                    source={{row_kind, row_id}}
                    destination={{col_kind, col_id}}
                    rules={cell_rules(@inventory, row_kind, row_id, col_kind, col_id)}
                    list_id={users_list_id(col_kind, col_id)}
                    now={@now}
                  />
                </td>
              </tr>
            </tbody>
          </table>
          <datalist :for={{kind, id, _} <- @columns} id={users_list_id(kind, id)}>
            <option :for={user <- destination_users(@inventory, kind, id)} value={user} />
          </datalist>
        </.data_grid_frame>
      </.dm_card>

      <.dm_card id="ssh-groups">
        <:title>Groups</:title>
        <p :if={@inventory.groups == []} class="text-sm text-on-surface-variant">
          No groups yet.
        </p>
        <ul class="text-sm space-y-1">
          <li
            :for={group <- @inventory.groups}
            id={"group-" <> group.id}
            class="flex justify-between"
          >
            <span>
              {group.name}
              <span class="text-on-surface-variant">
                ({group.kind}, {length(members(group))} members)
              </span>
            </span>
            <span class="flex gap-1">
              <.dm_btn
                id={"edit-group-" <> group.id}
                size="sm"
                variant="ghost"
                phx-click="group_edit"
                phx-value-id={group.id}
              >
                Edit
              </.dm_btn>
              <.dm_btn
                id={"delete-group-" <> group.id}
                size="sm"
                variant="error"
                phx-click="group_delete"
                phx-value-id={group.id}
              >
                Delete
              </.dm_btn>
            </span>
          </li>
        </ul>
      </.dm_card>

      <.dm_card :if={@editing_group} id="group-drawer" class="border border-primary">
        <:title>
          {if @editing_group.id, do: "Edit group", else: "New #{@editing_group.kind} group"}
        </:title>
        <.form for={%{}} id="group-form" phx-submit="group_save" class="space-y-3">
          <input type="hidden" name="group[id]" value={@editing_group.id} />
          <input type="hidden" name="group[kind]" value={@editing_group.kind} />
          <.dm_input id="group-name" name="group[name]" label="Name" value={@editing_group.name} />
          <%!--
            TODO(upstream): duskmoon-dev/phoenix-duskmoon-ui#205
            WORKAROUND(upstream): duskmoon-dev/phoenix-duskmoon-ui#205
            dm_checkbox currently emits boolean values only. Compose native controls
            for record selection until the package supports explicit array values.
          --%>
          <fieldset class="space-y-1">
            <legend class="text-sm">Members</legend>
            <label
              :for={{id, label} <- member_options(@inventory, @editing_group.kind)}
              class="flex gap-2 items-center text-sm"
            >
              <input
                type="checkbox"
                name="group[member_ids][]"
                value={id}
                checked={id in members(@editing_group)}
              />
              {label}
            </label>
          </fieldset>
          <span class="flex gap-2">
            <.dm_btn type="submit" variant="primary">Preview</.dm_btn>
            <.dm_btn type="button" variant="ghost" phx-click="group_close">Close</.dm_btn>
          </span>
        </.form>
      </.dm_card>
    </div>
    """
  end

  attr :source, :any, required: true
  attr :destination, :any, required: true
  attr :rules, :list, required: true
  attr :list_id, :string, required: true
  attr :now, :any, required: true

  defp cell(assigns) do
    {source_kind, source_id} = assigns.source
    {destination_kind, destination_id} = assigns.destination

    assigns =
      assign(assigns,
        id: "cell-#{source_kind}-#{source_id}-#{destination_kind}-#{destination_id}",
        source_value: "#{source_kind}/#{source_id}",
        destination_value: "#{destination_kind}/#{destination_id}"
      )

    ~H"""
    <div class="min-w-44 space-y-2">
      <.access_rule :for={rule <- @rules} rule={rule} now={@now} />
      <.form for={%{}} id={@id} phx-submit="cell" class="space-y-1">
        <input type="hidden" name="cell[source]" value={@source_value} />
        <input type="hidden" name="cell[destination]" value={@destination_value} />
        <.dm_input
          name="cell[user]"
          list={@list_id}
          placeholder="user"
          size="xs"
          class="w-24"
          aria-label="Destination user"
        />
        <details>
          <summary class="cursor-pointer text-xs">Access window (UTC)</summary>
          <.window_fields id={@id} prefix="cell" />
        </details>
        <span class="flex gap-1">
          <.dm_btn native_submit size="xs" variant="ghost" name="cell[effect]" value="allow">
            allow
          </.dm_btn>
          <.dm_btn native_submit size="xs" variant="ghost" name="cell[effect]" value="deny">
            deny
          </.dm_btn>
          <.dm_btn
            :if={@rules != []}
            native_submit
            size="xs"
            variant="ghost"
            name="cell[effect]"
            value="clear"
          >
            clear
          </.dm_btn>
        </span>
      </.form>
    </div>
    """
  end

  attr :rule, :map, required: true
  attr :now, :any, required: true

  defp access_rule(assigns) do
    assigns = assign(assigns, :state, Evaluator.rule_state(assigns.rule, assigns.now))

    ~H"""
    <details id={"ssh-rule-#{@rule.id}"} class="border-b border-outline-variant pb-1">
      <summary class="cursor-pointer whitespace-nowrap text-xs">
        {@rule.destination_user}
        <span class={if @rule.effect == "deny", do: "text-error", else: "text-success"}>
          {@rule.effect}
        </span>
        · {Phoenix.Naming.humanize(@state)}
      </summary>
      <.form for={%{}} id={"ssh-rule-window-#{@rule.id}"} phx-submit="rule_window" class="space-y-1">
        <input type="hidden" name="rule[id]" value={@rule.id} />
        <.window_fields
          id={"ssh-rule-#{@rule.id}"}
          prefix="rule"
          starts_at={Map.get(@rule, :starts_at)}
          ends_at={Map.get(@rule, :ends_at)}
        />
        <div class="flex items-center gap-1">
          <.dm_btn type="submit" size="xs" variant="ghost">Update window</.dm_btn>
          <.dm_btn
            id={"ssh-rule-toggle-#{@rule.id}"}
            type="button"
            size="xs"
            variant="ghost"
            phx-click="rule_toggle"
            phx-value-id={@rule.id}
          >
            {if @rule.enabled, do: "Disable", else: "Enable"}
          </.dm_btn>
        </div>
      </.form>
    </details>
    """
  end

  attr :id, :string, required: true
  attr :prefix, :string, required: true
  attr :starts_at, :string, default: nil
  attr :ends_at, :string, default: nil

  defp window_fields(assigns) do
    ~H"""
    <div class="space-y-1">
      <.dm_input
        id={"#{@id}-starts-at"}
        name={"#{@prefix}[starts_at]"}
        type="datetime-local"
        value={local_timestamp(@starts_at)}
        step="1"
        size="xs"
        label="Starts (UTC)"
      />
      <.dm_input
        id={"#{@id}-ends-at"}
        name={"#{@prefix}[ends_at]"}
        type="datetime-local"
        value={local_timestamp(@ends_at)}
        step="1"
        size="xs"
        label="Ends (UTC)"
      />
    </div>
    """
  end

  @doc """
  Translates one matrix cell edit into a rule batch.

  `allow`/`deny` replace only the cell's rules for that destination user;
  `clear` removes every rule in the cell.
  """
  def cell_changes(
        inventory,
        %{"source" => source, "destination" => destination, "effect" => effect} = attrs
      ) do
    user = String.trim(attrs["user"] || "")

    with [source_kind, source_id] <- String.split(source, "/", parts: 2),
         [destination_kind, destination_id] <- String.split(destination, "/", parts: 2),
         true <- effect in ["allow", "deny", "clear"] || :invalid,
         true <- (effect == "clear" or user != "") || :destination_user_required do
      rules = cell_rules(inventory, source_kind, source_id, destination_kind, destination_id)

      replaced =
        if effect == "clear", do: rules, else: Enum.filter(rules, &(&1.destination_user == user))

      draft = %{
        "op" => "rule_upsert",
        "effect" => effect,
        "source_kind" => source_kind,
        "source_id" => source_id,
        "destination_kind" => destination_kind,
        "destination_id" => destination_id,
        "destination_user" => user
      }

      {:ok, replace_cell_rules(replaced, draft, window_overrides(attrs, :keep_blank))}
    else
      :destination_user_required -> {:error, :destination_user_required}
      _ -> {:error, :invalid_cell}
    end
  end

  def cell_changes(_, _), do: {:error, :invalid_cell}

  def rule_changes(inventory, id, action) do
    case Enum.find(inventory.rules, &(&1.id == id)) do
      nil -> {:error, :rule_not_found}
      rule -> {:ok, [rule_upsert(rule, rule_overrides(rule, action))]}
    end
  end

  defp rule_overrides(rule, :toggle), do: %{"enabled" => !rule.enabled}
  defp rule_overrides(_, {:window, attrs}), do: window_overrides(attrs, :clear_blank)

  defp replace_cell_rules(rules, %{"effect" => "clear"}, _), do: delete_rules(rules)

  defp replace_cell_rules([rule], draft, window),
    do: [rule_upsert(rule, Map.merge(draft, window))]

  defp replace_cell_rules(rules, draft, window),
    do: delete_rules(rules) ++ [Map.merge(draft, window)]

  defp delete_rules(rules), do: Enum.map(rules, &%{"op" => "rule_delete", "id" => &1.id})

  defp rule_upsert(rule, overrides) do
    rule
    |> Map.take(@rule_fields)
    |> Map.new(fn {key, value} -> {Atom.to_string(key), value} end)
    |> Map.merge(overrides)
    |> Map.put("op", "rule_upsert")
  end

  defp window_overrides(attrs, blank) do
    values = Map.new(~w(starts_at ends_at), &{&1, utc_timestamp(attrs[&1])})

    if blank == :clear_blank,
      do: values,
      else: Map.reject(values, fn {_, value} -> is_nil(value) end)
  end

  defp utc_timestamp(value) when value in [nil, ""], do: nil

  defp utc_timestamp(
         <<_year::binary-size(4), "-", _month::binary-size(2), "-", _day::binary-size(2), "T",
           _hour::binary-size(2), ":", _minute::binary-size(2)>> = value
       ),
       do: value <> ":00Z"

  defp utc_timestamp(value) when is_binary(value), do: value <> "Z"
  defp utc_timestamp(value), do: value

  defp local_timestamp(nil), do: nil
  defp local_timestamp(timestamp), do: String.trim_trailing(timestamp, "Z")

  defp users_list_id(kind, id), do: "users-#{kind}-#{id}"

  defp rows(inventory) do
    Enum.map(
      Enum.filter(inventory.groups, &(&1.kind == "identity")),
      &{"identity_group", &1.id, "Group: " <> &1.name}
    ) ++
      for(
        identity <- inventory.identities,
        identity.status != "retired",
        do: {"identity", identity.id, identity.name}
      )
  end

  defp columns(inventory) do
    Enum.map(
      Enum.filter(inventory.groups, &(&1.kind == "host")),
      &{"host_group", &1.id, "Group: " <> &1.name}
    ) ++
      for(
        endpoint <- inventory.endpoints,
        endpoint.approved,
        do: {"endpoint", endpoint.agent_id, agent_name(inventory, endpoint.agent_id)}
      )
  end

  defp cell_rules(inventory, source_kind, source_id, destination_kind, destination_id),
    do:
      Enum.filter(inventory.rules, fn rule ->
        rule.source_kind == source_kind and rule.source_id == source_id and
          rule.destination_kind == destination_kind and rule.destination_id == destination_id
      end)

  defp destination_users(inventory, "endpoint", agent_id), do: users_of(inventory, [agent_id])

  defp destination_users(inventory, "host_group", id) do
    group = Enum.find(inventory.groups, &(&1.id == id))
    users_of(inventory, (group && group.agent_ids) || [])
  end

  defp users_of(inventory, agent_ids) do
    inventory.agents
    |> Enum.filter(&(&1.agent_id in agent_ids))
    |> Enum.flat_map(&Map.get(&1, :ssh_users, []))
    |> Enum.filter(& &1.unambiguous)
    |> Enum.map(& &1.username)
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp member_options(inventory, "host"),
    do: Enum.map(inventory.agents, &{&1.agent_id, &1.name || &1.agent_id})

  defp member_options(inventory, "identity"),
    do: for(i <- inventory.identities, i.status != "retired", do: {i.id, i.name})

  defp members(%{kind: "host"} = group), do: Map.get(group, :agent_ids, [])
  defp members(%{kind: "identity"} = group), do: Map.get(group, :identity_ids, [])

  defp agent_name(inventory, id),
    do: Enum.find_value(inventory.agents, id, &(&1.agent_id == id && (&1.name || id)))
end
