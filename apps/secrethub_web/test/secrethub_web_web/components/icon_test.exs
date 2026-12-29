defmodule SecretHub.Web.IconTest do
  use ExUnit.Case, async: true

  import Phoenix.LiveViewTest

  alias SecretHub.Web.{CoreComponents, PerformanceDashboardLive}

  @source_root Path.expand("../../../lib/secret_hub/web", __DIR__)

  test "all UI and brand icon IDs in templates and action data resolve to original artwork" do
    paths = Path.wildcard(Path.join(@source_root, "**/*.{ex,heex}"))
    assert paths != []

    for path <- paths do
      source = File.read!(path)

      refute source =~ ~r/<\.(?:icon|dm_mdi|dm_bsi|dm_icon_compat)\b|(?:name=|icon[:=]\s*)"hero-/,
             path

      for [_, name] <- Regex.scan(~r/"((?:ui|brand):[^"]+)"/, source) do
        assert {:ok, %{id: ^name}} = Duskmoon.Icons.resolve(name)
      end
    end
  end

  test "the browser icon is the compact SecretHub mark from the installed catalog" do
    logo = Application.app_dir(:secrethub_web, "priv/static/images/logo.svg")
    mark = Duskmoon.Icons.svg_string("brand:secrethub", variant: "small", width: 64, height: 64)

    assert File.read!(logo) |> String.trim() == mark
  end

  test "performance targets have labelled icons at both thresholds" do
    {:ok, socket} = PerformanceDashboardLive.mount(%{}, %{}, %Phoenix.LiveView.Socket{})

    for {agents, latency, ids, labels} <- [
          {999, 99, ["ui:close", "ui:check"], ["Target missed", "Target met"]},
          {1_000, 100, ["ui:check", "ui:close"], ["Target met", "Target missed"]}
        ] do
      metrics = %{socket.assigns.metrics | connected_agents: agents, p95_latency: latency}

      dashboard =
        render_component(&PerformanceDashboardLive.render/1,
          metrics: metrics,
          auto_refresh: false
        )
        |> LazyHTML.from_fragment()

      agent =
        LazyHTML.query(dashboard, "svg[data-icon='brand:secrethub-agent'][aria-hidden=true]")

      assert LazyHTML.attribute(agent, "data-icon-variant") == ["mono"]

      icons = LazyHTML.query(dashboard, "svg[role=img][aria-label^=Target]")
      assert LazyHTML.attribute(icons, "data-icon") == ids
      assert LazyHTML.attribute(icons, "aria-label") == labels
    end
  end

  test "grid actions keep the accessible button name and a decorative icon" do
    html = render_component(&CoreComponents.grid_action/1, icon: "ui:disable", label: "Disable")
    button = html |> LazyHTML.from_fragment() |> LazyHTML.query("button")
    icon = LazyHTML.query(button, "svg[aria-hidden=true]")

    assert LazyHTML.attribute(icon, "data-icon") == ["ui:disable"]
    assert button |> LazyHTML.text() |> String.trim() == "Disable"
  end

  test "flash messages render status and close icons without placeholders" do
    for {kind, name} <- [info: "ui:info-circle", error: "ui:error-circle"] do
      html =
        render_component(&CoreComponents.flash/1,
          kind: kind,
          flash: %{to_string(kind) => "Message"}
        )

      icons = html |> LazyHTML.from_fragment() |> LazyHTML.query("svg[aria-hidden=true]")

      assert LazyHTML.attribute(icons, "data-icon") == [name, "ui:close"]
      refute html =~ "data-icon-missing"
    end
  end
end
