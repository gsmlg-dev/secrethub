defmodule SecretHub.Web.ExternalPKIController do
  @moduledoc "Public CA files and explicit activation on the management endpoint only."
  use SecretHub.Web, :controller
  alias SecretHub.Core.PKI.External

  plug :guard

  defp guard(conn, _) do
    conn = put_resp_header(conn, "cache-control", "no-store")

    cond do
      not External.enabled?() -> conn |> send_resp(404, "") |> halt()
      conn.query_string != "" -> conn |> send_resp(400, "") |> halt()
      true -> conn
    end
  end

  def roots(conn, _), do: respond(conn, External.status())
  def impact(conn, %{"id" => id}), do: respond(conn, External.impact(id))

  def bundle(conn, %{"id" => id}) do
    case External.bundle(id) do
      {:ok, %{bundle: data, digest: digest}} ->
        conn
        |> put_resp_header("x-sh-bundle-sha256", digest)
        |> send_download({:binary, data},
          filename: "intermediate-#{id}.json",
          content_type: "application/json"
        )

      err ->
        respond(conn, err)
    end
  end

  for command <- [:register, :create, :crl, :accept, :cancel, :activate, :halt_issuance] do
    def unquote(command)(conn, _) do
      id = conn.path_params["id"]
      body = Map.drop(conn.body_params, ["_csrf_token"])
      respond(conn, execute(unquote(command), id, body))
    end
  end

  defp execute(:register, nil, %{"fingerprint" => fp, "bundle" => bytes} = b)
       when map_size(b) == 2 and is_binary(bytes),
       do: External.register_root(bytes, fp)

  defp execute(:create, nil, %{"root_id" => id} = b) when map_size(b) == 1,
    do: External.create_request(id)

  defp execute(:crl, id, %{"bundle" => bytes} = b) when map_size(b) == 1 and is_binary(bytes),
    do: External.update_crl(id, bytes)

  defp execute(:accept, id, %{"bundle" => bytes} = b) when map_size(b) == 1 and is_binary(bytes),
    do: External.import_reply(id, bytes)

  defp execute(:cancel, id, b) when b == %{}, do: External.cancel(id)

  defp execute(:activate, id, %{"expected_revision" => rev, "impact_sha256" => digest} = b)
       when map_size(b) == 2,
       do: External.activate(id, revision(rev), digest)

  defp execute(:halt_issuance, nil, %{"expected_revision" => rev} = b) when map_size(b) == 1,
    do: External.halt(revision(rev))

  defp execute(_, _, _), do: {:error, :invalid_request}

  defp revision(n) when is_integer(n), do: n

  defp revision(n) when is_binary(n) and byte_size(n) <= 18 do
    case Integer.parse(n) do
      {i, ""} -> i
      _ -> nil
    end
  end

  defp revision(_), do: nil

  defp respond(conn, {:ok, data}), do: json(conn, data)
  defp respond(conn, {:error, code}), do: conn |> put_status(status(code)) |> json(%{error: code})
  defp status(:not_found), do: 404
  defp status(:conflict), do: 409
  defp status(:expired), do: 410
  defp status(:vault_sealed), do: 423
  defp status(code) when code in [:unavailable, :witness_mismatch, :audit_unavailable], do: 503
  defp status(_), do: 422

  def index(conn, _), do: page(conn, nil, nil)

  def review(conn, %{"id" => id}) do
    case External.impact(id) do
      {:ok, review} -> page(conn, review, nil)
      {:error, error} -> page(conn, nil, error)
    end
  end

  def submit(conn, _) do
    params = conn.body_params

    op =
      Enum.find(
        [:register, :create, :crl, :accept, :cancel, :activate, :halt_issuance],
        &(to_string(&1) == params["command"])
      )

    case execute(op, params["target_id"], Map.drop(params, ~w(_csrf_token target_id command))) do
      {:ok, _} ->
        conn |> put_flash(:info, "Change recorded.") |> redirect(to: ~p"/admin/pki/external")

      {:error, error} ->
        page(conn, nil, error)
    end
  end

  defp page(conn, review, error) do
    case External.status() do
      {:ok, data} ->
        conn
        |> put_status(if(error, do: status(error), else: 200))
        |> render(:index, data: data, review: review, error: error)

      {:error, code} ->
        send_resp(
          conn,
          status(code),
          "Issuance state unavailable. Verify the independent checkpoint."
        )
    end
  end
end
