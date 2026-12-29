defmodule SecretHub.Web.PageControllerTest do
  use SecretHub.Web.ConnCase

  test "GET / shows the SecretHub and Agent marks with an accessible heading", %{conn: conn} do
    html = conn |> get(~p"/") |> html_response(200)
    page = LazyHTML.from_document(html)

    assert page |> LazyHTML.query("h1") |> LazyHTML.text() |> String.trim() == "SecretHub"

    assert LazyHTML.attribute(LazyHTML.query(page, "link[rel=icon]"), "href") == [
             "/images/logo.svg"
           ]

    for name <- ["brand:secrethub-lockup", "brand:secrethub-agent"] do
      assert LazyHTML.query(page, "svg[data-icon='#{name}'][aria-hidden=true]") |> Enum.any?()
    end

    refute html =~ "data-icon-missing"
  end
end
