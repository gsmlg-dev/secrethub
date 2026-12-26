defmodule SecretHub.Web.OperatorDevicesController do
  @moduledoc "Out-of-band enrollment behind the existing management mTLS and browser CSRF pipeline."
  use SecretHub.Web, :controller
  alias SecretHub.Core.Operator.Enrollment
  alias SecretHub.Web.OperatorEndpoint

  def index(conn, _params), do: page(conn, fn _ -> {:ok, %{}} end)

  def update(conn, params), do: page(conn, &execute(&1, params))

  defp page(conn, work) do
    conn = put_resp_header(conn, "cache-control", "no-store")

    with pid when is_pid(pid) <- Process.whereis(OperatorEndpoint),
         %{transactions: true} = config <- OperatorEndpoint.config(:operator) do
      {status, result} =
        case work.(config) do
          {:ok, attrs} -> {200, attrs}
          {:error, code} -> {422, %{error: code}}
        end

      conn
      |> put_status(status)
      |> render(:index,
        config_info:
          Map.take(config, [
            :environment_id,
            :origin,
            :root_sha256,
            :vault_enabled,
            :authorizations,
            :push_enabled
          ]),
        devices: Enrollment.list(config),
        result: result
      )
    else
      _ -> send_resp(conn, 404, "Not found")
    end
  rescue
    _ -> send_resp(conn, 503, "Operator enrollment unavailable")
  end

  defp execute(c, %{"action" => "invite"}) do
    with {:ok, info} <- Enrollment.invite(c), do: {:ok, %{invite: info}}
  end

  defp execute(c, %{"action" => "review", "pair_id" => id, "request" => request})
       when is_binary(request) do
    with {:ok, keys} <- Enrollment.review(c, id, request),
         do: {:ok, %{review: keys, pair_id: id, request: request}}
  end

  defp execute(
         c,
         %{
           "action" => "register",
           "pair_id" => id,
           "request" => req,
           "certificate" => certificate,
           "reviewed" => "yes",
           "kt" => kt,
           "ka" => ka
         } = params
       )
       when is_binary(certificate) and byte_size(certificate) <= 24_576 do
    leaf =
      certificate
      |> String.trim()
      |> String.replace_prefix("-----BEGIN CERTIFICATE-----", "")
      |> String.replace_suffix("-----END CERTIFICATE-----", "")
      |> String.replace(~r/\s/, "")

    with {:ok, doc} <-
           Enrollment.register(c, id, req, leaf, %{
             kt: kt,
             ka: ka,
             allow: params["vault"] == "yes",
             grants: Map.get(params, "grants", [])
           }),
         do: {:ok, %{response: Jason.encode!(doc)}}
  end

  defp execute(c, %{"action" => "revoke", "device_id" => id, "confirmed" => "yes"}) do
    with {:ok, _} <- Enrollment.revoke(c, id), do: {:ok, %{done: true}}
  end

  defp execute(c, %{"action" => "cancel", "pair_id" => id}) do
    with {:ok, _} <- Enrollment.cancel(c, id), do: {:ok, %{done: true}}
  end

  defp execute(_, _), do: {:error, :invalid_request}
end
