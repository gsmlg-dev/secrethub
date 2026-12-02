defmodule SecretHub.Web.AgentRuntimeSerializerTest do
  use ExUnit.Case, async: true

  alias Phoenix.Socket.Message
  alias SecretHub.Web.AgentRuntimeSerializer.{V1, V2}

  @topic "agent:runtime"

  test "both runtime socket protocols reject ambiguous nested audit keys before map decoding" do
    payload = ~s({"events":[{"pod_uid":"redacted-canary","pod_\\u0075id":"another"}]})

    for {serializer, raw} <- [
          {V1, ~s({"topic":"#{@topic}","event":"audit:batch","ref":"2","payload":#{payload}})},
          {V2, ~s(["1","2","#{@topic}","audit:batch",#{payload}])}
        ] do
      error =
        assert_raise Phoenix.Socket.InvalidMessageError, fn ->
          serializer.decode!(raw, opcode: :text)
        end

      refute Exception.message(error) =~ "redacted-canary"
    end
  end

  test "the v2 envelope accepts a maximum-size audit payload and retains runtime refs" do
    value = String.duplicate("x", 131_068)
    assert byte_size(Jason.encode!([value])) == 131_072
    raw = Jason.encode!(["1", "2", @topic, "audit:batch", %{"events" => [value]}])

    assert %Message{
             join_ref: "1",
             ref: "2",
             topic: @topic,
             event: "audit:batch",
             payload: %{"events" => [^value]}
           } = V2.decode!(raw, opcode: :text)
  end

  test "existing v1 runtime requests decode with Phoenix's message shape" do
    raw =
      Jason.encode!(%{
        "topic" => @topic,
        "ref" => "2",
        "event" => "agent:heartbeat",
        "payload" => %{}
      })

    assert %Message{topic: @topic, event: "agent:heartbeat", ref: "2", payload: %{}} =
             V1.decode!(raw, opcode: :text)
  end
end
