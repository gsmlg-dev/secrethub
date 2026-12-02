defmodule SecretHub.Web.AgentRuntimeSerializer do
  @moduledoc false

  alias SecretHub.Shared.Kubernetes.StrictJSON

  # Preserve the trusted endpoint's Bandit frame limit. Individual messages
  # such as audit batches and workload assertions enforce smaller limits.
  @max_frame_size 8_000_000
  def max_frame_size, do: @max_frame_size

  def decode_text!(raw) do
    case StrictJSON.decode(raw, @max_frame_size) do
      {:ok, value} -> value
      {:error, _} -> invalid_message!()
    end
  end

  def invalid_message!, do: raise(Phoenix.Socket.InvalidMessageError, "invalid Agent message")

  defmodule V1 do
    @moduledoc false
    @behaviour Phoenix.Socket.Serializer

    alias Phoenix.Socket.Message
    alias Phoenix.Socket.V1.JSONSerializer, as: PhoenixSerializer
    alias SecretHub.Web.AgentRuntimeSerializer

    @impl true
    defdelegate fastlane!(message), to: PhoenixSerializer

    @impl true
    defdelegate encode!(message), to: PhoenixSerializer

    @impl true
    def decode!(raw, _opts) do
      case AgentRuntimeSerializer.decode_text!(raw) do
        %{} = payload -> Message.from_map!(payload)
        _ -> AgentRuntimeSerializer.invalid_message!()
      end
    end
  end

  defmodule V2 do
    @moduledoc false
    @behaviour Phoenix.Socket.Serializer

    alias Phoenix.Socket.Message
    alias Phoenix.Socket.V2.JSONSerializer, as: PhoenixSerializer
    alias SecretHub.Web.AgentRuntimeSerializer

    @impl true
    defdelegate fastlane!(message), to: PhoenixSerializer

    @impl true
    defdelegate encode!(message), to: PhoenixSerializer

    @impl true
    def decode!(raw, opts) do
      case Keyword.fetch!(opts, :opcode) do
        :text -> decode_text!(raw)
        :binary -> PhoenixSerializer.decode!(raw, opts)
      end
    end

    defp decode_text!(raw) do
      case AgentRuntimeSerializer.decode_text!(raw) do
        [join_ref, ref, topic, event, payload | _] ->
          %Message{join_ref: join_ref, ref: ref, topic: topic, event: event, payload: payload}

        _ ->
          AgentRuntimeSerializer.invalid_message!()
      end
    end
  end
end
