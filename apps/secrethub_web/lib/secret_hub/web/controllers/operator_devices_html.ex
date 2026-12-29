defmodule SecretHub.Web.OperatorDevicesHTML do
  use SecretHub.Web, :html
  # Always render from the original bytes. Re-encoding the decoded JSON can
  # change its proof commitment and the out-of-band verification code.
  defp invitation_qr(source) do
    png = source |> EQRCode.encode(:m) |> EQRCode.png(width: 640)
    "data:image/png;base64," <> Base.encode64(png)
  end

  defp download_json(source), do: "data:application/json;base64," <> Base.encode64(source)

  embed_templates "operator_devices_html/*"
end
