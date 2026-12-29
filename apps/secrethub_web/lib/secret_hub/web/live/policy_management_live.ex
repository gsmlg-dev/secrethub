defmodule SecretHub.Web.PolicyManagementLive do
  @moduledoc "Inventory of runtime policy scopes and documents requiring operator review."
  use SecretHub.Web, :live_view

  alias SecretHub.Core.Policies
  alias SecretHub.Web.PolicyForm

  @impl true
  def mount(_params, _session, socket) do
    {:ok, socket |> assign(:page_title, "Policy Management") |> reload()}
  end

  @impl true
  def handle_event("delete_policy", %{"policy_id" => id}, socket) do
    result =
      case Enum.find(socket.assigns.policies, &(&1.id == id)) do
        nil -> {:error, :not_found}
        policy -> Policies.delete_runtime_policy(id, expected_revision: policy.cli_revision)
      end

    socket = reload(socket)

    case result do
      {:ok, _} ->
        {:noreply, put_flash(socket, :info, "Policy deleted")}

      {:error, reason} ->
        {:noreply, put_flash(socket, :error, Enum.join(PolicyForm.errors(reason), " "))}
    end
  end

  defp reload(socket) do
    policies = Policies.list_policies()
    reviews = Policies.runtime_policy_inventory(policies)
    assign(socket, policies: policies, reviews: Map.new(reviews, &{&1.id, &1}))
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
      <div class="mb-8">
        <h1 class="text-3xl font-bold text-on-surface">Policy Management</h1>
        <p class="mt-2 text-sm text-on-surface-variant">
          Create and manage access control policies for secrets.
        </p>
      </div>

      <!-- Create New Policy Button -->
      <div class="mb-6 flex justify-between items-center">
        <div class="flex gap-3">
          <.link
            navigate="/admin/policies/new"
            class="inline-flex items-center px-4 py-2 border border-transparent text-sm font-medium rounded-md shadow-sm text-primary-content bg-primary hover:bg-primary focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-primary"
          >
            <.dm_icon name="ui:add" class="-ml-1 mr-2 h-5 w-5" /> Create New Policy
          </.link>
          <.link
            navigate="/admin/policies/templates"
            class="inline-flex items-center px-4 py-2 border border-primary shadow-sm text-sm font-medium rounded-md text-primary bg-surface-container hover:bg-primary/5"
          >
            <.dm_icon name="ui:dashboard" class="-ml-1 mr-2 h-5 w-5" /> From Template
          </.link>
        </div>
      </div>

      <aside
        :if={map_size(@reviews) > 0}
        id="policy-review"
        class="mb-6 rounded-md border border-warning p-4"
      >
        <h2 class="font-medium">Review {map_size(@reviews)} policies</h2>
        <p class="text-sm">
          Check global policies and legacy documents before upgrading.
          Global policies apply to every matching runtime subject.
          Opening this list leaves all scopes and grants unchanged.
        </p>
      </aside>

      <!-- Policies List -->
      <div class="bg-surface-container shadow overflow-hidden sm:rounded-md">
        <ul role="list" class="divide-y divide-outline-variant">
          <%= if Enum.empty?(@policies) do %>
            <li class="px-6 py-12 text-center">
              <p class="text-on-surface-variant">
                No policies created yet. Create your first policy to get started.
              </p>
            </li>
          <% else %>
            <%= for policy <- @policies do %>
              <li id={"policy-#{policy.id}"} class="px-6 py-4 hover:bg-surface-container-low">
                <div class="flex items-center justify-between">
                  <div class="flex-1">
                    <div class="flex items-center">
                      <div class="flex-shrink-0">
                        <div class={"h-10 w-10 rounded-full flex items-center justify-center #{if policy.deny_policy, do: "bg-error/10", else: "bg-success/10"}"}>
                          <%= if policy.deny_policy do %>
                            <.dm_icon name="ui:block" class="h-6 w-6 text-error" />
                          <% else %>
                            <.dm_icon name="ui:shield-check" class="h-6 w-6 text-success" />
                          <% end %>
                        </div>
                      </div>
                      <div class="ml-4">
                        <div class="text-sm font-medium text-on-surface">{policy.name}</div>
                        <div class="text-sm text-on-surface-variant">{policy.description}</div>
                        <div class="mt-1 flex items-center gap-2 flex-wrap">
                          <span class={"inline-flex items-center px-2 py-0.5 rounded text-xs font-medium #{if policy.deny_policy, do: "bg-error/10 text-error", else: "bg-success/10 text-success"}"}>
                            {if policy.deny_policy, do: "DENY", else: "ALLOW"}
                          </span>
                          <span class="text-xs font-medium">
                            <%= cond do %>
                              <% policy.bindings_detached -> %>
                                Detached · no subjects
                              <% policy.entity_bindings == [] -> %>
                                <span class="text-warning">Global · all subjects</span>
                              <% true -> %>
                                Bound · {length(policy.entity_bindings || [])} subjects
                            <% end %>
                          </span>
                          <span
                            :if={policy.policy_document["conditions"] not in [nil, %{}]}
                            class="text-xs text-on-surface-variant"
                          >
                            Conditional
                          </span>
                        </div>
                        <div :if={review = @reviews[policy.id]} class="mt-1 text-sm text-warning">
                          <p :for={error <- review.errors}>Runtime policy {error}</p>
                        </div>
                      </div>
                    </div>
                  </div>
                  <div class="ml-4 flex-shrink-0 flex space-x-2">
                    <.link
                      navigate={"/admin/policies/#{policy.id}/simulate"}
                      class="inline-flex items-center px-3 py-1.5 border border-primary shadow-sm text-xs font-medium rounded text-primary bg-surface-container hover:bg-primary/5"
                    >
                      <.dm_icon name="ui:play" class="-ml-0.5 mr-1 h-4 w-4" /> Simulate
                    </.link>
                    <.link
                      navigate={"/admin/policies/#{policy.id}/edit"}
                      class="inline-flex items-center px-3 py-1.5 border border-outline-variant shadow-sm text-xs font-medium rounded text-on-surface bg-surface-container hover:bg-surface-container-low"
                    >
                      Edit
                    </.link>
                    <button
                      phx-click="delete_policy"
                      phx-value-policy_id={policy.id}
                      data-confirm={"Delete #{policy.name}? Removing a deny policy can enable access."}
                      class="inline-flex items-center px-3 py-1.5 border border-error shadow-sm text-xs font-medium rounded text-error bg-surface-container hover:bg-error/5"
                    >
                      Delete
                    </button>
                  </div>
                </div>
              </li>
            <% end %>
          <% end %>
        </ul>
      </div>
    </div>
    """
  end
end
