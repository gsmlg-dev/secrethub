defmodule SecretHub.Web.OperatorConfigTest do
  use ExUnit.Case, async: false

  alias SecretHub.Web.{OperatorConfig, OperatorEndpoint}

  @moduletag :tmp_dir
  @runtime Path.expand("../../../../config/core_runtime.exs", __DIR__)

  setup %{tmp_dir: dir} do
    path = Path.join(dir, "devices.json")
    File.write!(path, Jason.encode!(%{environment_id: "lab", devices: []}))

    variables = %{
      "SECRETHUB_ROLE" => "core",
      "SECRET_HUB_OPERATOR_ENABLED" => nil,
      "SECRET_HUB_OPERATOR_ORIGIN" => "https://operator.example.test",
      "SECRET_HUB_OPERATOR_ENVIRONMENT_ID" => "lab",
      "SECRET_HUB_OPERATOR_VAULT_REF" => "vault-a",
      "SECRET_HUB_OPERATOR_NODE_REF" => "node-a",
      "SECRET_HUB_OPERATOR_PROXY_TOKEN" =>
        Base.encode16(:crypto.strong_rand_bytes(32), case: :lower),
      "SECRET_HUB_OPERATOR_PROXY_TOKEN_FILE" => nil,
      "SECRET_HUB_OPERATOR_DEVICES_FILE" => path,
      "SECRET_HUB_OPERATOR_PORT" => nil,
      "SECRET_HUB_MANAGEMENT_ORIGIN" => "https://admin.example.test",
      "SECRET_HUB_MANAGEMENT_ALLOWED_ORIGINS" => "https://other.example.test",
      "SECRET_HUB_AGENT_ENDPOINT_PORT" => "4665",
      "PORT" => "4664"
    }

    saved = Map.new(variables, fn {key, _} -> {key, System.get_env(key)} end)
    on_exit(fn -> set_env(saved) end)
    set_env(variables)
    :ok
  end

  test "disabled by default, dedicated loopback listener only on explicit opt-in" do
    refute Application.fetch_env!(:secrethub_web, OperatorEndpoint)[:server]
    refute Process.whereis(OperatorEndpoint)
    assert runtime() == nil

    System.put_env("SECRET_HUB_OPERATOR_ENABLED", "true")
    config = runtime()
    assert config[:server]
    assert config[:http] == [ip: {127, 0, 0, 1}, port: 4667]
    assert config[:operator].origin == "https://operator.example.test"
    assert byte_size(config[:operator].proxy_token_hash) == 32
    refute inspect(config) =~ System.fetch_env!("SECRET_HUB_OPERATOR_PROXY_TOKEN")
  end

  test "foreign role, duplicate site, insecure origin or overlapping port are rejected" do
    assert_raise ArgumentError, fn -> OperatorConfig.load!(:agent) end
    assert_raise ArgumentError, fn -> OperatorConfig.load!(:human) end

    for origin <- [
          "http://operator.example.test",
          "https://admin.example.test",
          "https://OTHER.example.test:8443",
          "https://operator.example.test/path"
        ] do
      System.put_env("SECRET_HUB_OPERATOR_ORIGIN", origin)
      assert_raise ArgumentError, fn -> OperatorConfig.load!(:core) end
    end

    System.put_env("SECRET_HUB_OPERATOR_ORIGIN", "https://operator.example.test")

    for port <- ["4664", "4665", "4666", "0", "65536"] do
      System.put_env("SECRET_HUB_OPERATOR_PORT", port)
      assert_raise ArgumentError, fn -> OperatorConfig.load!(:all) end
    end
  end

  test "bad proxy material and missing registration file never activate a listener" do
    token = System.fetch_env!("SECRET_HUB_OPERATOR_PROXY_TOKEN")
    System.delete_env("SECRET_HUB_OPERATOR_PROXY_TOKEN")
    assert_raise ArgumentError, fn -> OperatorConfig.load!(:core) end
    System.put_env("SECRET_HUB_OPERATOR_PROXY_TOKEN", "short")
    assert_raise ArgumentError, fn -> OperatorConfig.load!(:core) end
    System.put_env("SECRET_HUB_OPERATOR_PROXY_TOKEN", token)
    System.delete_env("SECRET_HUB_OPERATOR_DEVICES_FILE")
    assert_raise ArgumentError, fn -> OperatorConfig.load!(:core) end
  end

  defp runtime do
    config = Config.Reader.read!(@runtime, env: :test)
    get_in(config, [:secrethub_web, OperatorEndpoint])
  end

  defp set_env(vars) do
    Enum.each(vars, fn
      {name, nil} -> System.delete_env(name)
      {name, value} -> System.put_env(name, value)
    end)
  end
end
