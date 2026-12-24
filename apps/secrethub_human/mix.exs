defmodule SecretHub.Human.MixProject do
  use Mix.Project

  def project do
    [
      app: :secrethub_human,
      version: "1.0.0-rc.42",
      build_path: "../../_build",
      config_path: "../../config/config.exs",
      deps_path: "../../deps",
      lockfile: "../../mix.lock",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      mod: {SecretHub.Human.Application, []},
      extra_applications: [:logger, :runtime_tools]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  defp deps do
    [
      {:phoenix, "~> 1.8"},
      {:phoenix_ecto, "~> 4.7"},
      {:ecto_sql, "~> 3.15"},
      {:postgrex, "~> 0.23"},
      {:bandit, "~> 1.16"},
      {:websock_adapter, "~> 0.7"},
      {:jason, "~> 1.4"},
      {:styx, "~> 0.2"},
      {:secrethub_core, in_umbrella: true},
      {:secrethub_web, in_umbrella: true, only: :test, runtime: false}
    ]
  end
end
