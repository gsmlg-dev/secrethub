defmodule SecretHub.Web.SecretManagementLiveTest do
  use ExUnit.Case, async: false

  import Phoenix.ConnTest
  @endpoint SecretHub.Web.Endpoint

  import Phoenix.LiveViewTest

  alias SecretHub.Core.{Repo, RuntimeDatabaseFixture, Secrets}
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Core.VaultTestHelpers
  alias SecretHub.Shared.Schemas.VaultConfig

  setup_all do
    RuntimeDatabaseFixture.prepare_template()
  end

  setup context do
    :ok = RuntimeDatabaseFixture.setup(context, default_repo: true)
    conn = init_test_session(build_conn(), %{admin_id: "test-admin"})

    {:ok, conn: conn}
  end

  test "grid filters use labelled form controls and show an empty state", %{conn: conn} do
    {:ok, view, _html} = live(conn, "/admin/secrets")

    assert has_element?(view, "#secrets-grid .data-grid-viewport table[aria-label=Secrets]")
    assert has_element?(view, "#secret-filters select.select[name=rotator]")
    assert has_element?(view, "#secret-search input.input[type=search][name=query]")
    assert has_element?(view, "#secrets-grid .data-grid-state", "No secrets yet.")
  end

  test "grid searches metadata and updates its result count", %{conn: conn} do
    unseal_test_vault()

    for number <- 1..2 do
      {:ok, _secret} =
        Secrets.create_secret(%{
          "name" => "Grid record #{number}",
          "secret_path" => "test.grid.#{number}",
          "description" => "Description #{number}",
          "value_format" => "structured",
          "secret_data" => %{"private-field-marker" => "private-value-marker"}
        })
    end

    {:ok, view, html} = live(conn, "/admin/secrets")
    refute html =~ "private-field-marker"
    refute html =~ "private-value-marker"
    assert has_element?(view, "#secrets-grid [role=status]", "2 secrets")

    view |> form("#secret-search", query: "description 2") |> render_change()
    assert has_element?(view, "tr[data-row-id]", "Grid record 2")
    refute has_element?(view, "tr[data-row-id]", "Grid record 1")
    assert has_element?(view, "#secrets-grid [role=status]", "1 secret")

    view |> form("#secret-search", query: "no such secret") |> render_change()
    assert has_element?(view, ".data-grid-state", "No secrets match your filters.")
    refute has_element?(view, "tr[data-row-id]")
  end

  test "new secret button opens the create form", %{conn: conn} do
    {:ok, view, _html} = live(conn, "/admin/secrets")

    html =
      view
      |> element("button#new-secret-button[type=button]", "New Secret")
      |> render_click()

    assert html =~ "Create New Secret"
    assert html =~ "Secret Name"
    assert html =~ "Value"
    assert html =~ "Rotator"
    assert html =~ "TTL (seconds)"
    assert html =~ ~s(phx-hook="PreserveFormValues")
    assert html =~ ~s(phx-change="update_form_values")
    assert html =~ ~s(name="secret[name]")
    assert html =~ ~s(name="secret[description]")
    assert html =~ ~s(name="secret[value]")
    assert html =~ ~s(name="secret[ttl_seconds]")
    refute html =~ "Secret Engine"
    refute html =~ "Secret Type"
    refute html =~ ~s(phx-change="validate")
  end

  test "structured edits preserve hidden non-string values and reject stale field operations", %{
    conn: conn
  } do
    unseal_test_vault()

    {:ok, secret} =
      Secrets.create_secret(%{
        "name" => "Hidden fields",
        "secret_path" => "test.ui.hidden",
        "value_format" => "structured",
        "secret_data" => %{
          "value" => "saved-sensitive",
          "object" => %{"private-object-field-marker" => true}
        }
      })

    {:ok, view, html} = live(conn, "/admin/secrets")
    assert html =~ "Structured data"

    html =
      view
      |> element("button[phx-click=edit_secret][phx-value-id='#{secret.id}']")
      |> render_click()

    refute html =~ "saved-sensitive"
    refute html =~ "private-object-field-marker"
    assert html =~ "Stored object value is hidden"
    assert {:ok, _} = Secrets.update_secret(secret.id, %{"description" => "concurrent update"})

    view
    |> element("#secret-form")
    |> render_submit(%{
      "secret" => %{
        "fields" => %{
          "0" => %{"name" => "renamed"}
        }
      }
    })

    assert render(view) =~ "changed since this editor was opened"
    refute render(view) =~ "saved-sensitive"
  end

  test "structured creation accepts arbitrary protocol-like keys and empty values", %{conn: conn} do
    unseal_test_vault()
    {:ok, view, _} = live(conn, "/admin/secrets")
    view |> element("#new-secret-button") |> render_click()

    view
    |> element("#secret-form")
    |> render_change(%{"secret" => %{"value_format" => "structured"}})

    for _ <- 1..4, do: view |> element("#add-secret-field") |> render_click()

    fields =
      ["value", "data", "format", "value_format"]
      |> Enum.with_index()
      |> Map.new(fn {name, index} ->
        {to_string(index), %{"name" => name, "value" => ""}}
      end)

    view
    |> element("#secret-form")
    |> render_submit(%{
      "secret" => %{
        "name" => "Arbitrary fields",
        "secret_path" => "test.ui.fields",
        "value_format" => "structured",
        "fields" => fields
      }
    })

    assert render(view) =~ "Secret created successfully"
    secret = Secrets.list_secrets() |> Enum.find(&(&1.secret_path == "test.ui.fields"))
    assert secret.value_format == "structured"
    assert {:ok, data, _} = Secrets.read_decrypted(secret.secret_path)
    assert data == Map.new(["value", "data", "format", "value_format"], &{&1, ""})
  end

  defp unseal_test_vault do
    start_supervised!({SealState, repo: Repo})
    :ok = VaultTestHelpers.await_vault_state(:not_initialized)
    {:ok, shares} = SealState.initialize(3, 2)
    for share <- Enum.take(shares, 2), do: assert({:ok, _} = SealState.unseal(share))
  end

  test "sealed vault prevents opening the create form", %{conn: conn} do
    with pid when is_pid(pid) <- Process.whereis(SealState) do
      GenServer.stop(pid)
    end

    Repo.delete_all(VaultConfig)
    start_supervised!({SealState, repo: Repo})
    :ok = VaultTestHelpers.await_vault_state(:not_initialized)
    {:ok, _shares} = SealState.initialize(3, 2)

    on_exit(fn ->
      with pid when is_pid(pid) <- Process.whereis(SealState) do
        GenServer.stop(pid)
      end
    end)

    {:ok, view, html} = live(conn, "/admin/secrets")

    assert html =~ ~s(id="vault-sealed-banner")
    assert html =~ "Vault sealed"

    html =
      view
      |> element("#new-secret-button", "New Secret")
      |> render_click()

    assert html =~ "Vault is sealed. Unseal the vault before creating secrets."
    assert html =~ ~s(href="/vault/unseal")
    refute html =~ "Create New Secret"
  end

  test "create form keeps typed values while moving between fields", %{conn: conn} do
    {:ok, view, _html} = live(conn, "/admin/secrets")

    view
    |> element("#new-secret-button", "New Secret")
    |> render_click()

    html =
      view
      |> element("#secret-form")
      |> render_change(%{"secret" => %{"name" => "Mini DB"}})

    assert html =~ ~s(value="Mini DB")

    html =
      view
      |> element("#secret-form")
      |> render_change(%{"secret" => %{"description" => "mini"}})

    assert html =~ ~s(value="Mini DB")
    assert html =~ ">mini</textarea>"
  end

  test "create form keeps a stable simplified model while fields change", %{conn: conn} do
    {:ok, view, _html} = live(conn, "/admin/secrets")

    html =
      view
      |> element("#new-secret-button", "New Secret")
      |> render_click()

    assert html =~ "TTL (seconds)"
    assert html =~ "0 means always alive."
    assert html =~ "Manual Web UI"
    refute html =~ "Rotation Period"
    refute html =~ "Secret Engine"
    refute html =~ "can't be blank"
    refute html =~ "can&#39;t be blank"

    html =
      view
      |> element("#secret-form")
      |> render_change(%{"secret" => %{"ttl_seconds" => "3600"}})

    assert html =~ ~s(value="3600")
    assert html =~ "TTL (seconds)"
    refute html =~ "Rotation Period"
    refute html =~ "can't be blank"
    refute html =~ "can&#39;t be blank"
  end
end
