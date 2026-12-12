defmodule SecretHub.Agent.Caddy.CommandTest do
  use ExUnit.Case, async: true
  alias SecretHub.Agent.Caddy.Command

  @moduletag :tmp_dir

  test "a timed out command and its subprocesses cannot keep modifying files", %{tmp_dir: dir} do
    script = Path.join(dir, "slow-command")
    marker = Path.join(dir, "late-write")

    File.write!(
      script,
      "#!#{System.find_executable("sh")}\n#{System.find_executable("sleep")} 0.4\n#{System.find_executable("touch")} '#{marker}'\n"
    )

    File.chmod!(script, 0o700)
    assert {:error, :command_timeout} = Command.run([script], 100)
    Process.sleep(600)
    refute File.exists?(marker)
  end
end
