defmodule SecretHub.Agent.Kubernetes.Provider do
  @moduledoc false

  alias SecretHub.Agent.Kubernetes.{Mount, ProviderSocket, SafeProtobuf, Transport}
  alias SecretHub.Agent.Kubernetes.V1alpha1.{CSIDriverProvider, VersionResponse}

  use GRPC.Server, service: CSIDriverProvider.Service, codecs: [SafeProtobuf]

  def version(_request, _stream) do
    %VersionResponse{
      version: "v1alpha1",
      runtime_name: "secrethub",
      runtime_version: to_string(Application.spec(:secrethub_agent, :vsn))
    }
  end

  def mount(request, stream) do
    case Transport.ticket(stream) do
      {:ok, ticket} ->
        opts = [
          deadline: stream.deadline,
          transport: ticket,
          send_response: &send_response(stream, &1, ticket)
        ]

        case Mount.run(request, ProviderSocket.profile(), opts) do
          :pending -> :noreply
          {:error, reason} -> fail!(reason)
        end

      {:error, reason} ->
        fail!(reason)
    end
  rescue
    error in GRPC.RPCError -> reraise error, __STACKTRACE__
    _ -> fail!(:internal_error)
  end

  defp send_response(stream, response, ticket) do
    GRPC.Server.send_reply(stream, response)
    :pending
  rescue
    _ in GRPC.RPCError ->
      Transport.reset(ticket)
      {:error, :transport_error}
  end

  defp fail!(reason),
    do: raise(GRPC.RPCError, status: code(reason), message: Atom.to_string(reason))

  defp code(reason) when reason in [:projection_invalid, :invalid_request], do: :invalid_argument
  defp code(:invalid_workload), do: :unauthenticated
  defp code(:timeout), do: :deadline_exceeded
  defp code(:rate_limited), do: :resource_exhausted
  defp code(:capability_unavailable), do: :failed_precondition
  defp code(reason) when reason in [:not_found, :secret_not_found], do: :not_found

  defp code(reason)
       when reason in [
              :binding_denied,
              :permission_denied,
              :revoked,
              :unauthorized,
              :disabled,
              :certificate_invalid,
              :invalid_identity,
              :invalid_principal,
              :expired
            ],
       do: :permission_denied

  defp code(reason)
       when reason in [
              :audit_unavailable,
              :authorization_unavailable,
              :core_unavailable,
              :kubernetes_unavailable,
              :reviewer_unauthorized,
              :sealed
            ],
       do: :unavailable

  defp code(_), do: :internal
end

defmodule SecretHub.Agent.Kubernetes.SafeProtobuf do
  @moduledoc false

  @behaviour GRPC.Codec

  @impl true
  def name, do: "proto"

  @impl true
  def encode(struct, _options \\ []), do: Protobuf.encode_to_iodata(struct)

  @impl true
  def decode(binary, module) do
    Protobuf.decode(binary, module)
  rescue
    _ -> reraise ArgumentError, [message: "invalid provider protobuf"], []
  end
end

defmodule SecretHub.Agent.Kubernetes.Endpoint do
  @moduledoc false

  use GRPC.Endpoint
  run(SecretHub.Agent.Kubernetes.Provider)
end
