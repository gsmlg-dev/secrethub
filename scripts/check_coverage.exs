# Native Mix exports one .coverdata per tested umbrella child. Compare line
# counts within each application so a large child cannot hide a missing one.
defmodule SecretHub.Coverage do
  @floors %{
    "secrethub_agent" => 73,
    "secrethub_cli" => 55,
    "secrethub_core" => 69,
    "secrethub_human" => 70,
    "secrethub_sdk" => 86,
    "secrethub_shared" => 32,
    "secrethub_web" => 59
  }

  def run do
    apps =
      Path.wildcard("apps/*/test/test_helper.exs")
      |> Enum.map(&(&1 |> Path.split() |> Enum.at(1)))
      |> Enum.sort()

    if apps != Enum.sort(Map.keys(@floors)), do: raise("Review the coverage inventory")

    rows = Enum.map(apps, &measure/1)

    summary =
      ["| Application | Covered lines | Coverage | CI minimum |", "|---|---:|---:|---:|"] ++
        Enum.map(rows, fn {app, hits, total, pct} ->
          "| #{app} | #{hits}/#{total} | #{Float.round(pct, 2)}% | #{@floors[app]}% |"
        end)

    report = Enum.join(summary, "\n") <> "\n"
    IO.write(report)
    File.mkdir_p!("cover")
    File.write!("cover/summary.md", report)

    if path = System.get_env("GITHUB_STEP_SUMMARY"), do: File.write!(path, report, [:append])

    for {app, _, _, pct} <- rows, app in ~w(secrethub_sdk secrethub_human), pct < 90 do
      IO.puts("::warning::#{app} remains below its 90% standalone target")
    end

    if Enum.any?(rows, fn {app, _, _, pct} -> pct < @floors[app] end),
      do: raise("Application coverage below CI minimum")
  end

  defp measure(app) do
    {:ok, pid} = :cover.start()
    {:ok, output} = StringIO.open("")
    Process.group_leader(pid, output)

    try do
      :ok = :cover.import(~c"apps/#{app}/cover/ci.coverdata")
      [_ | _] = modules = :cover.imported_modules()
      {:result, lines, []} = :cover.analyse(modules, :coverage, :line)
      {hits, total} = counts(lines)
      if hits == 0, do: raise("No coverage data for #{app}")
      {app, hits, total, hits * 100 / total}
    after
      :cover.stop()
      StringIO.close(output)
    end
  end

  # As in Mix.Tasks.Test.Coverage, ignore generated line zero and count each
  # module/line once, even when multiple clauses share a source line.
  def counts(lines) do
    unique =
      Enum.reduce(lines, %{}, fn
        {{_, 0}, _}, acc -> acc
        {key, {covered, _}}, acc -> Map.update(acc, key, covered, &max(&1, covered))
      end)

    {Enum.count(unique, fn {_, hits} -> hits > 0 end), map_size(unique)}
  end
end

SecretHub.Coverage.run()
