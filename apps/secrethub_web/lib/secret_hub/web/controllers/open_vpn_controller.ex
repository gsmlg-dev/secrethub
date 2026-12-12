defmodule SecretHub.Web.OpenVPNController do
  @moduledoc "Operator-only import and profile download for OpenVPN."

  use SecretHub.Web, :controller

  alias SecretHub.Core.OpenVPN
  alias Plug.Conn.Utils

  @authority_fields ~w(ca_certificate ca_private_key tls_crypt_key crl server_name port server_certificate server_private_key password clients revoked_serials)
  @client_fields ~w(name certificate private_key password)

  def import_authority(conn, _params) do
    import_json(conn, @authority_fields, &OpenVPN.import_authority/1)
  end

  def import_client(conn, _params) do
    import_json(conn, @client_fields, &OpenVPN.import_client/1)
  end

  def download_profile(conn, %{"name" => name}) do
    conn = put_resp_header(conn, "cache-control", "no-store")

    case OpenVPN.export_client(name) do
      {:ok, profile} ->
        send_download(conn, {:binary, profile},
          filename: "#{name}.ovpn",
          content_type: "application/x-openvpn-profile"
        )

      {:error, reason} ->
        {status, _code} = error_response(reason)
        send_resp(conn, status, "OpenVPN profile unavailable")
    end
  end

  defp import_json(conn, fields, import) do
    conn = put_resp_header(conn, "cache-control", "no-store")

    with [content_type] <- get_req_header(conn, "content-type"),
         {:ok, "application", "json", _parameters} <- Utils.media_type(content_type) do
      case import.(Map.take(conn.body_params, fields)) do
        {:ok, _} ->
          conn |> put_status(:created) |> json(%{data: %{imported: true}})

        {:error, reason} ->
          {status, code} = error_response(reason)
          conn |> put_status(status) |> json(%{error: code})
      end
    else
      _ -> conn |> put_status(:unsupported_media_type) |> json(%{error: "json_required"})
    end
  end

  defp error_response(reason)
       when reason in [
              :vault_sealed,
              :vault_unavailable,
              :storage_unavailable,
              :audit_unavailable
            ],
       do: {:service_unavailable, Atom.to_string(reason)}

  defp error_response(reason) when reason in [:already_configured, :already_exists],
    do: {:conflict, Atom.to_string(reason)}

  defp error_response(:import_disabled), do: {:forbidden, "import_disabled"}

  defp error_response(reason) when reason in [:not_found, :not_configured],
    do: {:not_found, Atom.to_string(reason)}

  defp error_response(reason) when reason in [:disabled, :expired, :no_private_key],
    do: {:conflict, Atom.to_string(reason)}

  defp error_response(reason) when reason in [:invalid_authority, :invalid_client, :invalid_name],
    do: {:unprocessable_entity, Atom.to_string(reason)}

  defp error_response(_reason), do: {:unprocessable_entity, "invalid_request"}
end
