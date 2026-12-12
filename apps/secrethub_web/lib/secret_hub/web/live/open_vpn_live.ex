defmodule SecretHub.Web.OpenVPNLive do
  @moduledoc "Management view for the OpenVPN authority and client certificates."

  use SecretHub.Web, :live_view

  alias SecretHub.Core.OpenVPN

  @impl true
  def mount(_params, _session, socket) do
    {:ok,
     assign(socket,
       vpn: OpenVPN.status(),
       endpoint: OpenVPN.configured_endpoint(),
       authority_form: authority_form(nil),
       issue_form: issue_form()
     )}
  end

  @impl true
  def handle_event("initialize_authority", params, socket) do
    fields = params["authority"]

    case initialize_authority(socket.assigns.endpoint, fields) do
      {:ok, :initialized} = result ->
        respond(socket, result, "OpenVPN authority initialized.")

      {:error, reason} ->
        {:noreply,
         socket
         |> assign(
           vpn: OpenVPN.status(),
           endpoint: OpenVPN.configured_endpoint(),
           authority_form: authority_form(fields)
         )
         |> put_flash(:error, authority_error(reason))}
    end
  end

  def handle_event("issue_client", %{"client" => %{"name" => name} = params}, socket)
      when is_binary(name) do
    case OpenVPN.issue_client(String.trim(name), params["password"]) do
      {:ok, _} ->
        {:noreply,
         socket
         |> assign(vpn: OpenVPN.status(), issue_form: issue_form())
         |> put_flash(:info, "Client issued. Download its OpenVPN profile to connect.")}

      {:error, reason} ->
        {:noreply,
         socket
         |> assign(:issue_form, issue_form(name))
         |> put_flash(:error, error_message(reason))}
    end
  end

  def handle_event("disable_client", %{"name" => name}, socket) when is_binary(name) do
    respond(socket, OpenVPN.disable_client(name), "Client disabled and certificate revoked.")
  end

  def handle_event("enable_client", %{"name" => name} = params, socket) when is_binary(name) do
    respond(
      socket,
      OpenVPN.enable_client(name, params["password"]),
      "Client enabled. Import the new profile on the device."
    )
  end

  def handle_event(_event, _params, socket), do: {:noreply, socket}

  defp initialize_authority(%{server_name: name, port: port}, _fields),
    do: OpenVPN.initialize(name, port)

  defp initialize_authority(nil, %{"server_name" => name, "port" => port})
       when is_binary(name) and is_binary(port) do
    case Integer.parse(port) do
      {port, ""} -> OpenVPN.initialize(String.trim(name), port)
      _ -> {:error, :invalid_endpoint}
    end
  end

  defp initialize_authority(nil, _fields), do: {:error, :invalid_endpoint}

  defp authority_form(%{"server_name" => name, "port" => port})
       when is_binary(name) and is_binary(port),
       do: to_form(%{"server_name" => name, "port" => port}, as: :authority)

  defp authority_form(_fields), do: to_form(%{"port" => "1194"}, as: :authority)

  defp respond(socket, {:ok, _}, message) do
    {:noreply, socket |> assign(:vpn, OpenVPN.status()) |> put_flash(:info, message)}
  end

  defp respond(socket, {:error, reason}, _message),
    do: {:noreply, put_flash(socket, :error, error_message(reason))}

  defp issue_form(name \\ ""), do: to_form(%{"name" => name}, as: :client)

  defp authority_error(:invalid_endpoint), do: "Enter a valid server name and UDP port."
  defp authority_error(:endpoint_mismatch), do: "The configured endpoint changed. Submit again."
  defp authority_error(:already_configured), do: "The OpenVPN authority is already initialized."
  defp authority_error(:vault_sealed), do: "Unseal the vault to initialize the OpenVPN authority."
  defp authority_error(:vault_unavailable), do: "The vault is unavailable."
  defp authority_error(_reason), do: "The OpenVPN authority could not be initialized."

  defp error_message(:invalid_name), do: "Enter a valid client name."
  defp error_message(:passphrase_required), do: "Set a passphrase for the replacement profile."
  defp error_message(:invalid_passphrase), do: "Use a passphrase of up to 1024 bytes."
  defp error_message(:already_exists), do: "A client with that name already exists."
  defp error_message(:not_found), do: "This client no longer exists."
  defp error_message(:not_configured), do: "Initialize the OpenVPN authority first."
  defp error_message(:vault_sealed), do: "Unseal the vault to manage OpenVPN clients."
  defp error_message(:vault_unavailable), do: "The vault is unavailable."
  defp error_message(_reason), do: "The OpenVPN client could not be updated."

  @impl true
  def render(assigns) do
    ~H"""
    <div id="openvpn-management" class="mx-auto max-w-7xl min-w-0 space-y-4 p-6">
      <.header>
        OpenVPN
        <:subtitle :if={@vpn.configured}>
          {@vpn.server_name}:{@vpn.port} · UDP
        </:subtitle>
      </.header>

      <.dm_card :if={!@vpn.configured} variant="bordered">
        <:title>Initialize OpenVPN authority</:title>
        <.form
          for={@authority_form}
          id="openvpn-authority-initialize"
          phx-submit="initialize_authority"
          class="max-w-xl space-y-4"
        >
          <p class="text-sm text-on-surface-variant">
            SecretHub will generate a dedicated CA, server certificate, revocation list, and tls-crypt key.
          </p>
          <p :if={@endpoint} class="text-sm">
            Endpoint configured by deployment
            <code class="break-all">{@endpoint.server_name}:{@endpoint.port}</code>
          </p>
          <div :if={is_nil(@endpoint)} class="grid gap-4 sm:grid-cols-[2fr_1fr]">
            <.dm_input
              field={@authority_form[:server_name]}
              label="Server name"
              placeholder="vpn.example.com"
              required
            />
            <.dm_input
              field={@authority_form[:port]}
              type="number"
              label="UDP port"
              min="1"
              max="65535"
              required
            />
          </div>
          <.dm_btn type="submit" variant="primary" phx-disable-with="Initializing…">
            Initialize authority
          </.dm_btn>
        </.form>
      </.dm_card>

      <.dm_card :if={@vpn.configured} variant="bordered">
        <:title>OpenVPN authority</:title>
        <dl class="grid gap-3 text-sm">
          <div>
            <dt class="text-on-surface-variant">CA SHA-256 fingerprint</dt>
            <dd><code id="openvpn-ca-fingerprint" class="break-all">{@vpn.ca_fingerprint}</code></dd>
          </div>
          <div>
            <dt class="text-on-surface-variant">CRL next update</dt>
            <dd>
              <time id="openvpn-crl-next-update" datetime={DateTime.to_iso8601(@vpn.crl_next_update)}>
                {Calendar.strftime(@vpn.crl_next_update, "%Y-%m-%d %H:%M UTC")}
              </time>
            </dd>
          </div>
        </dl>
      </.dm_card>

      <.data_grid_frame
        :if={@vpn.configured}
        id="openvpn-clients-grid"
        label="OpenVPN clients"
        pinned_actions
      >
        <:toolbar>
          <h2 class="text-sm font-semibold">Clients</h2>
          <.form
            for={@issue_form}
            id="openvpn-client-issue"
            phx-submit="issue_client"
            class="data-grid-toolbar-extra items-end"
          >
            <.dm_input field={@issue_form[:name]} label="Client name" size="sm" required />
            <.dm_input
              field={@issue_form[:password]}
              type="password"
              label="Profile passphrase (optional)"
              size="sm"
              autocomplete="new-password"
            />
            <.dm_btn type="submit" variant="primary" size="sm">Issue client</.dm_btn>
          </.form>
        </:toolbar>
        <.dm_table data={@vpn.clients} compact hover>
          <:col :let={client} label="Client">
            <span class="font-medium">{client.name}</span>
          </:col>
          <:col :let={client} label="Status">
            <.dm_badge
              variant={if client.enabled && !client.expired, do: "success", else: "neutral"}
              size="sm"
              soft
            >
              {cond do
                !client.enabled -> "Disabled"
                client.expired -> "Expired"
                true -> "Enabled"
              end}
            </.dm_badge>
          </:col>
          <:col :let={client} label="Certificate serial">
            <code class="text-xs">{client.serial}</code>
          </:col>
          <:col :let={client} label="Expires">
            <time datetime={DateTime.to_iso8601(client.expires_at)}>
              {Calendar.strftime(client.expires_at, "%Y-%m-%d %H:%M UTC")}
            </time>
          </:col>
          <:col
            :let={client}
            label="Actions"
            label_class="data-grid-actions-cell"
            class="data-grid-actions-cell"
          >
            <div class="inline-flex flex-wrap items-center justify-center gap-1">
              <.form
                :if={client.enabled && client.exportable}
                for={%{}}
                action={~p"/admin/openvpn/clients/#{client.name}/profile"}
                method="post"
              >
                <.dm_btn type="submit" size="xs" variant="outline">Download .ovpn</.dm_btn>
              </.form>
              <.dm_btn
                :if={client.enabled}
                size="xs"
                variant="ghost"
                class="text-error"
                phx-click="disable_client"
                phx-value-name={client.name}
                data-confirm={
                  "Disable #{client.name} and permanently revoke its certificate? Enabling it again requires a new profile."
                }
              >
                Disable
              </.dm_btn>
              <.dm_btn
                :if={(!client.enabled || client.expired) && !client.passphrase_protected}
                size="xs"
                variant="ghost"
                phx-click="enable_client"
                phx-value-name={client.name}
              >
                {if client.enabled, do: "Renew", else: "Enable"}
              </.dm_btn>
              <form
                :if={(!client.enabled || client.expired) && client.passphrase_protected}
                phx-submit="enable_client"
                class="flex items-end gap-2"
              >
                <input type="hidden" name="name" value={client.name} />
                <.dm_input
                  type="password"
                  name="password"
                  label="New profile passphrase"
                  size="sm"
                  autocomplete="new-password"
                  required
                />
                <.dm_btn type="submit" size="xs" variant="ghost">
                  {if client.enabled, do: "Renew", else: "Enable"}
                </.dm_btn>
              </form>
            </div>
          </:col>
        </.dm_table>
        <:empty :if={@vpn.clients == []}>
          <p>No OpenVPN clients.</p>
        </:empty>
      </.data_grid_frame>
    </div>
    """
  end
end
