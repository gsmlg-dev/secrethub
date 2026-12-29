defmodule SecretHub.Core.Agents.ConnectionManagerTest do
  use ExUnit.Case, async: false

  alias SecretHub.Core.Agents.ConnectionManager

  setup do
    start_supervised!({ConnectionManager, name: :connection_manager_test})
    :ok
  end

  test "registers and lists an active trusted connection" do
    socket_pid = self()

    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-abc",
               socket_pid,
               %{hostname: "build-01"}
             )

    assert ConnectionManager.connected?(:connection_manager_test, "agent-123")

    assert {:ok, connection} =
             ConnectionManager.get_connection(:connection_manager_test, "agent-123")

    assert connection.agent_id == "agent-123"
    assert connection.cert_serial == "serial-abc"
    assert connection.socket_pid == socket_pid
    assert connection.metadata.hostname == "build-01"
  end

  test "replaces an existing connection for the same agent" do
    first = spawn(fn -> Process.sleep(:infinity) end)
    second = self()

    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-old",
               first,
               %{}
             )

    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-new",
               second,
               %{}
             )

    assert {:ok, connection} =
             ConnectionManager.get_connection(:connection_manager_test, "agent-123")

    assert connection.cert_serial == "serial-new"
    refute Process.alive?(first)
  end

  test "disconnect_agent removes the connection and sends a disconnect message" do
    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-abc",
               self(),
               %{}
             )

    assert :ok =
             ConnectionManager.disconnect_agent(
               :connection_manager_test,
               "agent-123",
               :revoked
             )

    refute ConnectionManager.connected?(:connection_manager_test, "agent-123")
    assert_receive {:secrethub_agent_disconnect, :revoked}
  end

  test "a disconnect request scoped to a replaced channel cannot disconnect its successor" do
    start_supervised!({ConnectionManager, name: ConnectionManager}, id: :disconnect_manager)
    id = "agent-123"
    old = spawn(fn -> Process.sleep(:infinity) end)
    assert :ok = ConnectionManager.register_connection(id, "serial-old", old, %{})
    assert :ok = ConnectionManager.register_connection(id, "serial-new", self(), %{})
    assert {:error, :not_connected} = ConnectionManager.request_disconnect(id, old)
    refute_received {:secrethub_agent_disconnect, _}
    assert ConnectionManager.connected?(id)
    assert {:ok, :requested} = ConnectionManager.request_disconnect(id, self())
    assert_receive {:secrethub_agent_disconnect, :operator_disconnect}
  end

  test "pid-scoped unregister ignores stale channel termination after reconnect" do
    first = spawn(fn -> Process.sleep(:infinity) end)
    second = spawn(fn -> Process.sleep(:infinity) end)

    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-old",
               first,
               %{}
             )

    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-new",
               second,
               %{}
             )

    assert :stale =
             ConnectionManager.unregister_connection_for_pid(
               :connection_manager_test,
               "agent-123",
               first,
               :normal
             )

    assert {:ok, connection} =
             ConnectionManager.get_connection(:connection_manager_test, "agent-123")

    assert connection.socket_pid == second
    assert connection.cert_serial == "serial-new"

    assert :ok =
             ConnectionManager.unregister_connection_for_pid(
               :connection_manager_test,
               "agent-123",
               second,
               :normal
             )

    refute ConnectionManager.connected?(:connection_manager_test, "agent-123")
  end

  test "pid-scoped unregister reports missing when manager already removed the connection" do
    assert :ok =
             ConnectionManager.register_connection(
               :connection_manager_test,
               "agent-123",
               "serial-abc",
               self(),
               %{}
             )

    assert :ok =
             ConnectionManager.disconnect_agent(
               :connection_manager_test,
               "agent-123",
               :operator_disconnect
             )

    assert_receive {:secrethub_agent_disconnect, :operator_disconnect}

    assert :missing =
             ConnectionManager.unregister_connection_for_pid(
               :connection_manager_test,
               "agent-123",
               self(),
               :normal
             )
  end
end
