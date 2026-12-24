defmodule SecretHub.Web.MixProject do
  use Mix.Project

  def project do
    [
      app: :secrethub_web,
      version: "1.0.0-rc.42",
      build_path: "../../_build",
      config_path: "../../config/config.exs",
      deps_path: "../../deps",
      lockfile: "../../mix.lock",
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      test_coverage: [summary: [threshold: 0]],
      aliases: aliases(),
      deps: deps(),
      compilers: [:phoenix_live_view] ++ Mix.compilers(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  # Configuration for the OTP application.
  #
  # Type `mix help compile.app` for more information.
  def application do
    [
      mod: {SecretHub.Web.Application, []},
      extra_applications: [:logger, :runtime_tools]
    ]
  end

  def cli do
    [
      preferred_envs: [precommit: :test]
    ]
  end

  # Specifies which paths to compile per environment.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # Specifies your project dependencies.
  #
  # Type `mix help deps` for examples and options.
  defp deps do
    [
      {:phoenix, "~> 1.8"},
      {:phoenix_html, "~> 4.4"},
      {:phoenix_live_reload, "~> 1.7",
       only: :dev, runtime: System.find_executable("inotifywait") != nil},
      {:phoenix_live_view, "~> 1.2"},
      {:phoenix_ecto, "~> 4.7"},
      {:lazy_html, "~> 0.1"},
      {:phoenix_live_dashboard, "~> 0.9"},
      {:duskmoon_bundler_runtime, "~> 10.1"},
      {:duskmoon_bundler, "~> 10.1", runtime: Mix.env() == :dev},
      {:duskmoon_phoenix, "~> 2.8"},
      {:duskmoon_icons, "~> 2.8"},
      # MDEx 0.16 requires a parser for Duskmoon's server-rendered Markdown.
      {:mdex_native, "~> 0.5"},
      {:heroicons,
       github: "tailwindlabs/heroicons",
       tag: "v2.2.0",
       sparse: "optimized",
       app: false,
       compile: false,
       depth: 1},
      {:swoosh, "~> 1.32"},
      {:http_fetch, "~> 1.0"},
      {:telemetry_metrics, "~> 1.2"},
      {:telemetry_poller, "~> 1.3"},
      {:gettext, "~> 1.1"},
      {:jason, "~> 1.4"},
      {:dns_cluster, "~> 0.3"},
      {:bandit, "~> 1.16"},
      {:ecto, "~> 3.15"},
      {:postgrex, "~> 0.23"},
      {:secrethub_shared, in_umbrella: true},
      {:secrethub_core, in_umbrella: true},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false}
    ]
  end

  # Aliases are shortcuts or tasks specific to the current project.
  # For example, to install project dependencies and perform other setup tasks, run:
  #
  #     $ mix setup
  #
  # See the documentation for `Mix` for more info on aliases.
  defp aliases do
    [
      setup: ["deps.get", "assets.setup", "assets.build"],
      "assets.setup": ["npm.install"],
      "assets.build": ["duskmoon_bundler.build secrethub_web --tailwind"],
      "assets.deploy": [
        "phx.digest.clean",
        "duskmoon_bundler.build secrethub_web --tailwind",
        "phx.digest"
      ],
      precommit: ["compile --warning-as-errors", "deps.unlock --unused", "format", "test"],
      lint: ["credo --strict", "dialyzer"]
    ]
  end
end
