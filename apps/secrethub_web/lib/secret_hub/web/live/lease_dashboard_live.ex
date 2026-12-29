defmodule SecretHub.Web.LeaseDashboardLive do
  @moduledoc "Current persisted lease inventory, excluding credential payloads."

  use SecretHub.Web, :live_view

  import Ecto.Query

  alias SecretHub.Core.Repo
  alias SecretHub.Shared.LaunchProfile
  alias SecretHub.Shared.Schemas.Lease

  @impl true
  def mount(_params, _session, socket) do
    if connected?(socket), do: :timer.send_interval(30_000, :refresh_dashboard)
    {:ok, assign(socket, page_title: "Lease Dashboard", inventory: inventory())}
  end

  @impl true
  def handle_info(:refresh_dashboard, socket) do
    {:noreply, assign(socket, :inventory, inventory())}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div class="space-y-6">
      <h2 class="text-2xl font-bold">Lease Dashboard</h2>
      <p :if={!LaunchProfile.enabled?(:dynamic_secrets)}>
        Dynamic secrets are disabled for this profile.
      </p>
      <p :if={is_nil(@inventory)} role="status">Lease records unavailable</p>
      <div :if={@inventory} class="space-y-6">
        <.dm_card>
          <:title>Unexpired, unrevoked lease records</:title>
          <p :if={@inventory.engines == []}>No active lease records.</p>
          <dl :for={{engine, count} <- @inventory.engines} class="flex justify-between gap-2">
            <dt>{engine || "Unspecified engine"}</dt><dd>{count}</dd>
          </dl>
        </.dm_card>
        <.dm_card>
          <:title>Next expirations</:title>
          <ol>
            <li :for={lease <- @inventory.upcoming} class="flex flex-wrap justify-between gap-2">
              <code>{lease.lease_id}</code>
              <span>{lease.engine_type}</span>
              <time>{DateTime.to_iso8601(lease.expires_at)}</time>
            </li>
          </ol>
          <p :if={@inventory.upcoming == []}>No upcoming expirations.</p>
        </.dm_card>
      </div>
    </div>
    """
  end

  defp inventory do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    active = from(l in Lease, where: not l.revoked and l.expires_at > ^now)

    %{
      engines:
        Repo.all(
          from(l in active,
            group_by: l.engine_type,
            order_by: l.engine_type,
            select: {l.engine_type, count()}
          )
        ),
      upcoming:
        Repo.all(
          from(l in active,
            order_by: [l.expires_at, l.lease_id],
            limit: 10,
            select: map(l, [:lease_id, :engine_type, :expires_at])
          )
        )
    }
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> nil
  end
end
