defmodule SecretHub.Web.AgentDetailsComponent do
  @moduledoc """
  LiveComponent for displaying detailed agent information.
  """

  use SecretHub.Web, :live_component
  alias SecretHub.Web.AgentManagement

  @remove_confirmation_text "I know this is dangerous"

  @impl true
  def update(assigns, socket) do
    socket =
      socket
      |> assign(assigns)
      |> assign(:activities, AgentManagement.activity(assigns.agent.id))
      |> assign_new(:show_remove_modal, fn -> false end)
      |> assign_new(:remove_validation_errors, fn -> [] end)
      |> assign_new(:remove_confirmation_text, fn -> @remove_confirmation_text end)

    {:ok, socket}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="bg-surface-container rounded-lg shadow p-6">
      <div class="flex justify-between items-start mb-6">
        <div>
          <h3 class="text-xl font-semibold text-on-surface">
            {@agent.name}
          </h3>
          <p class="text-sm text-on-surface-variant">
            Agent ID: <code class="bg-surface-container px-1 py-0.5 rounded">{@agent.id}</code>
          </p>
        </div>
        <.link navigate={~p"/admin/audit"} class="btn btn-secondary btn-sm">Audit log</.link>
      </div>

      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        <!-- Connection Info -->
        <div class="space-y-4">
          <h4 class="text-lg font-medium text-on-surface">Connection Information</h4>

          <div class="space-y-3">
            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Status</span>
              <span class={"inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium #{status_badge_color(@agent.status)}"}>
                {Atom.to_string(@agent.status)}
              </span>
            </div>

            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">IP Address</span>
              <span class="text-sm text-on-surface">{@agent.ip_address}</span>
            </div>

            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Operating System</span>
              <span class="text-sm text-on-surface">{@agent.os}</span>
            </div>

            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Agent Version</span>
              <span class="text-sm text-on-surface">{@agent.version}</span>
            </div>

            <%= if @agent.connection_time do %>
              <div class="flex justify-between">
                <span class="text-sm font-medium text-on-surface-variant">Connected Since</span>
                <span class="text-sm text-on-surface">
                  {format_datetime(@agent.connection_time)}
                </span>
              </div>
            <% end %>

            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Last Seen</span>
              <span class="text-sm text-on-surface">
                {format_datetime(@agent.last_seen)}
              </span>
            </div>

            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Uptime</span>
              <span class="text-sm text-on-surface">
                {format_uptime(@agent.uptime_hours)}
              </span>
            </div>
          </div>
        </div>

        <!-- Security Info -->
        <div class="space-y-4">
          <h4 class="text-lg font-medium text-on-surface">Security Information</h4>

          <div class="space-y-3">
            <div class="flex justify-between">
              <span class="text-sm font-medium text-on-surface-variant">Registration</span>
              <span>{@agent.registration}</span>
            </div>
            <div class="space-y-2">
              <span class="text-sm font-medium text-on-surface-variant">Certificate fingerprint</span>
              <p class="break-all text-xs font-mono">
                {@agent.certificate_fingerprint || "Unavailable"}
              </p>
            </div>
          </div>
        </div>
      </div>

      <div class="mt-6">
        <h4 class="text-lg font-medium mb-4">Recent audit events</h4>
        <p :if={is_nil(@activities)}>Audit events unavailable</p>
        <p :if={@activities == []}>No recorded events for this Agent.</p>
        <ul class="space-y-2">
          <li :for={activity <- @activities || []} class="flex flex-wrap justify-between gap-2">
            <span>#{activity.sequence_number} {activity.event_type}</span>
            <time>{format_datetime(activity.timestamp)}</time>
          </li>
        </ul>
      </div>

      <div class="mt-6 border-t pt-6">
        <h4 class="text-lg font-medium text-on-surface mb-4">Agent Actions</h4>
        <div class="flex flex-wrap gap-4">
          <button
            :if={@agent.connected}
            phx-click="disconnect_agent"
            phx-value-id={@agent.id}
            class="btn btn-secondary"
            data-confirm="Disconnect this session? The Agent can reconnect automatically."
          >
            Disconnect
          </button>

          <button
            :if={@agent.registration != :revoked}
            id="revoke-agent-action"
            phx-click="revoke_agent"
            phx-value-id={@agent.id}
            data-confirm={"Revoke #{@agent.name} (#{@agent.id}) and its certificate? This blocks future connections and expires leases."}
            class="btn btn-danger"
          >
            Revoke Agent
          </button>

          <button
            id="remove-agent-action"
            phx-click="show_remove_agent_modal"
            phx-value-id={@agent.id}
            phx-target={@myself}
            class="btn btn-danger"
          >
            Remove Agent
          </button>
        </div>
      </div>

      <%= if @show_remove_modal do %>
        <div class="fixed inset-0 bg-surface-container-low0 bg-opacity-75 z-50 flex items-center justify-center p-4">
          <div class="bg-surface-container rounded-lg shadow-xl max-w-2xl w-full">
            <div class="px-6 py-4 border-b border-outline-variant">
              <h3 class="text-lg font-medium text-error">Remove Agent</h3>
            </div>

            <form
              phx-submit="confirm_remove_agent"
              phx-target={@myself}
              class="px-6 py-4 space-y-4"
            >
              <p class="text-sm text-on-surface">
                Removing {@agent.name} deletes the registration and its owned credentials.
                Shared reference sources and audit history remain. Remove dependent applications
                and unbind policies first. To block re-enrollment, revoke the Agent and keep its registration.
              </p>
              <p class="text-sm text-on-surface-variant">
                Type this exact text to continue:
              </p>
              <pre class="bg-surface-container-low p-3 rounded-md text-xs font-mono border border-outline-variant whitespace-pre-wrap">{@remove_confirmation_text}</pre>
              <input
                type="text"
                name="remove[confirmation]"
                autocomplete="off"
                class="input block w-full border border-outline-variant rounded-md shadow-sm py-2 px-3 focus:outline-none focus:ring-error focus:border-error sm:text-sm"
              />

              <%= if !Enum.empty?(@remove_validation_errors) do %>
                <div class="bg-error/5 border-l-4 border-error p-4">
                  <ul class="text-sm text-error list-disc list-inside">
                    <%= for error <- @remove_validation_errors do %>
                      <li>{error}</li>
                    <% end %>
                  </ul>
                </div>
              <% end %>

              <div class="flex justify-end space-x-3 pt-4">
                <button
                  type="button"
                  phx-click="cancel_remove_agent"
                  phx-target={@myself}
                  class="btn btn-secondary"
                >
                  Cancel
                </button>
                <button type="submit" class="btn btn-danger">
                  Remove Agent
                </button>
              </div>
            </form>
          </div>
        </div>
      <% end %>
    </div>
    """
  end

  @impl true
  def handle_event("show_remove_agent_modal", _params, socket) do
    socket =
      socket
      |> assign(:show_remove_modal, true)
      |> assign(:remove_validation_errors, [])

    {:noreply, socket}
  end

  @impl true
  def handle_event("cancel_remove_agent", _params, socket) do
    socket =
      socket
      |> assign(:show_remove_modal, false)
      |> assign(:remove_validation_errors, [])

    {:noreply, socket}
  end

  @impl true
  def handle_event(
        "confirm_remove_agent",
        %{"remove" => %{"confirmation" => @remove_confirmation_text}},
        socket
      ) do
    agent_id = socket.assigns.agent.id
    send(self(), {:remove_agent, agent_id})

    socket =
      socket
      |> assign(:show_remove_modal, false)
      |> assign(:remove_validation_errors, [])

    {:noreply, socket}
  end

  @impl true
  def handle_event("confirm_remove_agent", _params, socket) do
    socket =
      socket
      |> assign(:remove_validation_errors, ["Confirmation text does not match"])

    {:noreply, socket}
  end

  # Helper functions
  defp status_badge_color(:connected), do: "bg-success/10 text-success"
  defp status_badge_color(:disconnected), do: "bg-surface-container text-on-surface"
  defp status_badge_color(_), do: "bg-error/10 text-error"

  defp format_datetime(nil), do: "Never"

  defp format_datetime(datetime) do
    DateTime.to_string(datetime)
  end

  defp format_uptime(nil), do: "—"
  defp format_uptime(hours) when hours < 1, do: "< 1 hour"
  defp format_uptime(hours) when hours < 24, do: "#{Float.round(hours, 1)} hours"
  defp format_uptime(hours) when hours < 168, do: "#{Float.round(hours / 24, 1)} days"
  defp format_uptime(hours), do: "#{Float.round(hours / 168, 1)} weeks"
end
