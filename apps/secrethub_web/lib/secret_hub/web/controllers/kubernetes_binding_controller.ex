defmodule SecretHub.Web.KubernetesBindingController do
  @moduledoc "Operator-managed workload delegation on the Caddy-protected management API."

  use SecretHub.Web, :controller

  alias SecretHub.Core.KubernetesBindings

  @actor "operator:management-api"

  def create(conn, %{"kind" => kind}),
    do: kind |> KubernetesBindings.create(conn.body_params, @actor) |> respond(conn, :created)

  def show(conn, %{"kind" => kind, "id" => id}),
    do: kind |> KubernetesBindings.fetch(id) |> respond(conn, :ok)

  def update(conn, %{"kind" => kind, "id" => id}),
    do: kind |> KubernetesBindings.update(id, conn.body_params, @actor) |> respond(conn, :ok)

  def create_policy(conn, %{"id" => id}) do
    case KubernetesBindings.create_policy(id, conn.body_params, @actor) do
      {:ok, policy} ->
        render_data(conn, Map.take(policy, [:id, :name, :entity_bindings]), :created)

      {:error, reason} ->
        render_error(conn, reason)
    end
  end

  defp respond({:ok, binding}, conn, status),
    do: render_data(conn, KubernetesBindings.describe(binding), status)

  defp respond({:error, reason}, conn, _status), do: render_error(conn, reason)

  defp render_data(conn, data, status),
    do:
      conn
      |> put_resp_header("cache-control", "no-store")
      |> put_status(status)
      |> json(%{data: data})

  defp render_error(conn, reason) do
    {status, code} = error_response(reason)

    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_status(status)
    |> json(%{error: code})
  end

  defp error_response(:not_found), do: {:not_found, "not_found"}

  defp error_response(reason) when reason in [:audit_unavailable, :storage_unavailable],
    do: {:service_unavailable, Atom.to_string(reason)}

  defp error_response(%Ecto.Changeset{errors: errors}) do
    if Enum.any?(errors, fn {_field, {_message, opts}} -> opts[:constraint] == :unique end),
      do: {:conflict, "conflict"},
      else: {:unprocessable_entity, "invalid_request"}
  end

  defp error_response(_), do: {:unprocessable_entity, "invalid_request"}
end
