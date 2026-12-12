defmodule SecretHub.Agent.Caddy.CLITest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureIO
  alias SecretHub.Agent.Caddy.CLI

  test "invalid arguments and configuration fail with sanitized diagnostics" do
    assert capture_io(:stderr, fn -> assert CLI.run([]) == 2 end) =~ "Usage:"

    assert capture_io(:stderr, fn ->
             assert CLI.run(["prepare", "--config", "/no/such/file"]) == 2
           end) == "Invalid Caddy delivery configuration.\n"
  end
end
