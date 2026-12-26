defmodule SecretHub.Core.Auth.CliAccessRaceTest do
  use ExUnit.Case, async: false

  alias SecretHub.Core.Auth.{AppRole, CliAccess}
  alias SecretHub.Core.Operator.CLI
  alias SecretHub.Core.{Repo, RuntimeDatabaseFixture}

  test "parallel poll transactions on independent connections deliver one token" do
    # Shared sandbox connections serialize calls even without row locks.
    RuntimeDatabaseFixture.setup()
    {:ok, _} = AppRole.create_role("poll-test")
    {:ok, [role]} = CLI.list("roles", nil, 1)
    {:ok, request} = CliAccess.create_request(%{}, "127.0.0.1")

    assert {:ok, :ok} =
             Repo.transaction(fn ->
               CLI.apply_action("cli.approve", request.id, role.id, "device")
             end)

    parent = self()
    repo = Repo.get_dynamic_repo()
    pollers = for _ <- 1..6, do: Task.async(fn -> poll(parent, repo, request.request_id) end)

    for task <- pollers do
      pid = task.pid
      assert_receive {:ready, ^pid}, 5_000
    end

    for task <- pollers, do: send(task.pid, :poll)

    results = Task.await_many(pollers, 10_000)
    assert Enum.count(results, &match?({:ok, {:approved, _}}, &1)) == 1
    assert Enum.count(results, &(&1 == {:ok, {:error, :already_consumed}})) == 5

    assert {:ok, _} = CliAccess.revoke_request(request.id, "admin")
    assert {:error, :revoked} = CliAccess.poll_request(request.request_id)
  end

  defp poll(parent, repo, id) do
    Repo.put_dynamic_repo(repo)

    Repo.transaction(fn ->
      send(parent, {:ready, self()})

      receive do
        :poll -> CliAccess.poll_request(id)
      after
        7_000 -> flunk("pollers did not start")
      end
    end)
  end
end
