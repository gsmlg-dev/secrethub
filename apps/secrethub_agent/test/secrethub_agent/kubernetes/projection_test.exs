defmodule SecretHub.Agent.Kubernetes.ProjectionTest do
  use ExUnit.Case, async: true

  alias SecretHub.Shared.Kubernetes.Projection

  defp params(files) do
    %{
      "formatVersion" => "1",
      "objects" => Jason.encode!([%{"path" => "test.credentials", "files" => files}])
    }
  end

  defp text(file), do: %{"file" => file, "field" => "password", "format" => "text"}

  test "rejects paths AtomicWriter can't safely publish and colliding outputs before Core reads" do
    for file <- [
          "/etc/x",
          "dir//x",
          "dir/../x",
          "dir/./x",
          "dir/..data",
          "x\\y",
          "x\n",
          String.duplicate("a", 241)
        ] do
      assert {:error, :projection_invalid} = Projection.parse_parameters(params([text(file)]))
    end

    for files <- [
          [text("x"), text("x/y")],
          [text("x/y"), text("x")],
          [text("x"), text("x")],
          [Map.put(text("x"), "fileMode", "0644")]
        ] do
      assert {:error, :projection_invalid} = Projection.parse_parameters(params(files))
    end
  end

  test "projects a single generation as byte-exact text and deterministic JSON, or fails closed" do
    bundle = %{
      "file" => "creds.json",
      "fields" => ["password", "account"],
      "format" => "json",
      "fileMode" => "0400"
    }

    assert {:ok, [object]} = Projection.parse_parameters(params([text("pwd"), bundle]))

    assert {:ok,
            [
              %{path: "pwd", mode: 0o444, contents: "line\n\n"},
              %{path: "creds.json", mode: 0o400, contents: contents}
            ]} =
             Projection.render(object, %{
               "password" => "line\n\n",
               "account" => "alice",
               "hidden" => "ignored"
             })

    assert contents == ~S({"account":"alice","password":"line\n\n"})
    assert {:error, :projection_invalid} = Projection.render(object, %{"password" => "value"})
  end
end
