defmodule SecretHub.Web.PolicySimulatorLive do
  @moduledoc "Simulate a single current runtime policy against a specific typed subject and UTC instant."
  use SecretHub.Web, :live_view

  alias SecretHub.Core.{AuthorizationVersions, PolicyEvaluator}
  alias SecretHub.Web.PolicyForm

  @impl true
  def mount(%{"id" => policy_id}, _session, socket) do
    case PolicyForm.get_policy(policy_id) do
      {:ok, policy} ->
        socket =
          assign(socket,
            policy: policy,
            subjects: PolicyForm.subjects(policy.entity_bindings || []),
            fields: %{"operation" => "read"},
            operations: PolicyForm.operations([]),
            simulation_result: nil,
            error: nil,
            page_title: "Simulate Policy"
          )

        {:ok, socket}

      _ ->
        {:ok, socket |> put_flash(:error, "Policy not found") |> redirect(to: "/admin/policies")}
    end
  end

  @impl true
  def handle_event("change_context", fields, socket) do
    {:noreply, assign(socket, fields: fields, simulation_result: nil, error: nil)}
  end

  def handle_event("run_simulation", fields, socket) do
    socket = assign(socket, fields: fields, simulation_result: nil)
    policy = socket.assigns.policy

    with {:ok, current} <- PolicyForm.get_policy(policy.id),
         true <- current.cli_revision == policy.cli_revision,
         {:ok, context} <- context(fields, socket.assigns.operations) do
      result = PolicyEvaluator.simulate(current, context)
      {:noreply, assign(socket, simulation_result: result, error: nil)}
    else
      {:error, :invalid_context} ->
        {:noreply,
         assign(socket, error: "Choose an existing subject, valid path, operation and UTC time.")}

      _ ->
        {:noreply,
         assign(socket, error: "Policy changed or was removed. Reload before simulating.")}
    end
  end

  def handle_event("clear_results", _, socket) do
    {:noreply, assign(socket, :simulation_result, nil)}
  end

  defp context(fields, operations) do
    with {:ok, subject} <- AuthorizationVersions.resolve_binding(fields["entity_id"]),
         {:ok, path} <- PolicyEvaluator.normalize_runtime_path(fields["secret_path"]),
         true <- fields["operation"] in operations,
         {:ok, timestamp} <- timestamp(fields["timestamp"]) do
      {:ok,
       %{
         entity_id: subject,
         secret_path: path,
         operation: fields["operation"],
         timestamp: timestamp
       }}
    else
      _ -> {:error, :invalid_context}
    end
  end

  defp timestamp(value) when value in [nil, ""], do: {:ok, DateTime.utc_now()}

  defp timestamp(value) when is_binary(value) and byte_size(value) == 16 do
    with {:ok, date} <- NaiveDateTime.from_iso8601(value <> ":00") do
      DateTime.from_naive(date, "Etc/UTC")
    end
  end

  defp timestamp(_), do: :error

  @impl true
  def render(assigns) do
    ~H"""
    <div class="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      <div class="flex justify-between items-center mb-4">
        <h1 class="text-3xl font-bold">Policy Simulator</h1>
        <.link navigate="/admin/policies" class="btn btn-outline">Back to Policies</.link>
      </div>
      <p class="mb-6 text-sm text-on-surface-variant">
        Simulating <strong>{@policy.name}</strong>
        alone. A live request also requires a trusted identity,
        valid resource and approval under all applicable policies. Other denies can override a match.
      </p>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form
          id="simulation"
          phx-change="change_context"
          phx-submit="run_simulation"
          class="bg-surface-container shadow rounded-lg p-6 space-y-4"
        >
          <h2 class="text-lg font-medium">Simulation Context</h2>
          <p :if={@error} role="alert" class="text-error">{@error}</p>
          <label class="block">
            Subject
            <select name="entity_id" class="select w-full" required>
              <option value="">Select an Agent or application</option>
              <option :for={{id, label} <- @subjects} value={id} selected={id == @fields["entity_id"]}>
                {label} · {id}
              </option>
            </select>
          </label>
          <label class="block">
            Resource path
            <input
              type="text"
              name="secret_path"
              value={@fields["secret_path"]}
              class="input w-full"
              placeholder="prod.db.postgres"
              required
            />
          </label>
          <label class="block">
            Operation
            <select name="operation" class="select w-full">
              <option :for={op <- @operations} value={op} selected={op == @fields["operation"]}>
                {op}
              </option>
            </select>
          </label>
          <label class="block">
            UTC time (optional)
            <input
              type="datetime-local"
              name="timestamp"
              value={@fields["timestamp"]}
              class="input w-full"
            />
          </label>
          <div class="flex gap-3">
            <button type="submit" class="btn btn-primary">Run Simulation</button>
            <button
              :if={@simulation_result}
              type="button"
              class="btn btn-outline"
              phx-click="clear_results"
            >
              Clear
            </button>
          </div>
        </form>
        <section class="bg-surface-container shadow rounded-lg p-6">
          <h2 class="text-lg font-medium mb-4">Simulation Results</h2>
          <div :if={@simulation_result} id="simulation-result">
            <h3 class={[
              "font-semibold",
              if(@simulation_result.result == :allow, do: "text-success", else: "text-error")
            ]}>
              {if @simulation_result.result == :allow, do: "Policy allows", else: "Policy denies"}
            </h3>
            <p>{@simulation_result.reason}</p>
            <p class="text-sm text-on-surface-variant">
              {DateTime.to_iso8601(@simulation_result.evaluated_at)}
            </p>
            <dl class="mt-4">
              <div :for={step <- @simulation_result.steps} class="p-2 break-all">
                <dt class="text-sm font-medium">{step.step}</dt>
                <dd class="text-xs">{step.message}</dd>
              </div>
            </dl>
          </div>
          <details class="mt-6">
            <summary>Saved policy document</summary>
            <pre class="text-xs overflow-x-auto">{Jason.encode!(@policy.policy_document, pretty: true)}</pre>
          </details>
        </section>
      </div>
    </div>
    """
  end
end
