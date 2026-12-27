defmodule SecretHub.Agent.Caddy.CLITest do
  # These exact diagnostic assertions capture the VM-wide :standard_error device.
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO
  alias SecretHub.Agent.Caddy.CLI
  alias SecretHub.Agent.HostCredentials.HTTPAuth

  test "offline authentication document works only for the configured account and mode" do
    for mode <- ["basic", "proxy"] do
      args = ["auth-document", "--mode", mode, "--username", "reader"]
      password = Base.url_encode64(:crypto.strong_rand_bytes(24))
      document = capture_io(password <> "\n", fn -> assert CLI.run(args) == 0 end)
      refute document =~ password
      request = %{"mode" => mode, "username" => "reader", "password" => password}
      assert :allow == HTTPAuth.verify(document, request)
      assert :deny == HTTPAuth.verify(document, %{request | "password" => "wrong"})
      assert :unavailable == HTTPAuth.verify(document, %{request | "mode" => "other"})
    end
  end

  test "invalid inputs print neither a password nor a partial document" do
    for {name, input} <- [
          {"a:b", "invalid"},
          {"reader", "one\ntwo"},
          {"reader", String.duplicate("a", 1025)}
        ] do
      args = ["auth-document", "--mode", "basic", "--username", name]

      assert capture_io(:stderr, fn ->
               assert capture_io(input, fn -> assert CLI.run(args) == 2 end) == ""
             end) == "Invalid Caddy authentication input. Pipe one password on stdin.\n"
    end
  end

  test "invalid arguments and configuration fail with sanitized diagnostics" do
    assert capture_io(:stderr, fn -> assert CLI.run([]) == 2 end) =~ "Usage:"

    assert capture_io(:stderr, fn ->
             assert CLI.run(["prepare", "--config", "/no/such/file"]) == 2
           end) == "Invalid Caddy delivery configuration.\n"
  end
end
