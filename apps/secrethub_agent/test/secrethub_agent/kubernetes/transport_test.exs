defmodule SecretHub.Agent.Kubernetes.TransportTest do
  use ExUnit.Case

  alias SecretHub.Agent.Kubernetes.Transport
  alias SecretHub.Agent.Kubernetes.V1alpha1.{CSIDriverProvider, VersionRequest, VersionResponse}

  @moduletag skip: :os.type() != {:unix, :linux}
  @timeout 2_000
  @stream_id 1
  @preface "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
  @value "synthetic provider response"

  defmodule Server do
    use GRPC.Server, service: CSIDriverProvider.Service

    def version(_request, stream) do
      test_pid = Process.whereis(SecretHub.Agent.Kubernetes.TransportTest)
      {:ok, ticket} = Transport.ticket(stream)
      :ok = Transport.watch(ticket, test_pid)
      send(test_pid, {:transport_watched, ticket, stream.payload.pid})

      GRPC.Server.send_reply(stream, %VersionResponse{runtime_name: "synthetic provider response"})

      :noreply
    end
  end

  defmodule Endpoint do
    use GRPC.Endpoint
    run(Server)
  end

  setup do
    {:ok, _} = Application.ensure_all_started(:grpc_server)
    Process.register(self(), __MODULE__)
    :ok = Transport.init_registry()
    name = "sh-csi-#{System.pid()}-#{System.unique_integer([:positive])}.sock"
    path = Path.join(System.tmp_dir!(), name)

    {:ok, _listener, :undefined} =
      GRPC.Server.start_endpoint(Endpoint, 0,
        adapter_opts: [
          ip: {:local, path},
          protocols: [:http2],
          stream_handlers: [Transport, :grpc_stream_h],
          num_acceptors: 1,
          idle_timeout: @timeout * 2
        ]
      )

    on_exit(fn ->
      :ok = GRPC.Server.stop_endpoint(Endpoint)
      File.rm(path)
    end)

    {:ok, socket} = :gen_tcp.connect({:local, path}, 0, [:binary, active: false], @timeout)
    :ok = :gen_tcp.send(socket, [@preface, :cow_http2.settings(%{initial_window_size: 0})])
    assert {:settings, _settings} = receive_frame(socket)
    :ok = :gen_tcp.send(socket, :cow_http2.settings_ack())

    {:ok, socket: socket}
  end

  test "reports completion when the client's window is already open", %{socket: socket} do
    :ok = :gen_tcp.send(socket, :cow_http2.settings(%{initial_window_size: 1_024}))
    {_ticket, decoder, _request_pid} = start_request(socket)
    assert_successful_response(socket, decoder)
  end

  test "reports normal completion after flow control permits the full gRPC response", %{
    socket: socket
  } do
    {_ticket, decoder, request_pid} = start_request(socket)
    worker = Process.monitor(request_pid)
    assert_receive {:DOWN, ^worker, :process, ^request_pid, _}, @timeout
    assert_connection_responds(socket)
    refute_receive {:provider_transport_finished, _}, 50

    :ok = :gen_tcp.send(socket, :cow_http2.window_update(@stream_id, 1_024))
    assert_successful_response(socket, decoder)
  end

  test "a provider reset discards the stalled response and leaves the connection usable", %{
    socket: socket
  } do
    {ticket, _decoder, _request_pid} = start_request(socket)
    :ok = Transport.reset(ticket)

    assert {:rst_stream, @stream_id, :internal_error} = receive_stream_frame(socket)
    assert_receive {:provider_transport_finished, {:error, :transport_error}}, @timeout
    assert_connection_responds(socket)
    refute_received {:provider_transport_finished, :ok}
  end

  test "a client cancelling a stalled response reports transport failure", %{socket: socket} do
    {_ticket, _decoder, _request_pid} = start_request(socket)
    :ok = :gen_tcp.send(socket, :cow_http2.rst_stream(@stream_id, :cancel))

    assert_receive {:provider_transport_finished, {:error, :transport_error}}, @timeout
    assert_connection_responds(socket)
    refute_received {:provider_transport_finished, :ok}
  end

  defp start_request(socket) do
    {header_block, _encoder} =
      :cow_hpack.encode([
        {":method", "POST"},
        {":scheme", "http"},
        {":authority", "localhost"},
        {":path", "/v1alpha1.CSIDriverProvider/Version"},
        {"content-type", "application/grpc"},
        {"te", "trailers"}
      ])

    protobuf = VersionRequest.encode(%VersionRequest{version: "v1alpha1"})
    request = <<0, byte_size(protobuf)::32, protobuf::binary>>

    :ok =
      :gen_tcp.send(socket, [
        :cow_http2.headers(@stream_id, :nofin, header_block),
        :cow_http2.data(@stream_id, :fin, request)
      ])

    assert_receive {:transport_watched, ticket, request_pid}, @timeout
    assert {:headers, @stream_id, :nofin, :head_fin, block} = receive_stream_frame(socket)
    {headers, decoder} = :cow_hpack.decode(block)
    assert {":status", "200"} in headers
    {ticket, decoder, request_pid}
  end

  defp assert_successful_response(socket, decoder) do
    assert {:data, @stream_id, :nofin, <<0, size::32, protobuf::binary-size(size)>>, _length} =
             receive_stream_frame(socket)

    assert %VersionResponse{runtime_name: @value} = VersionResponse.decode(protobuf)

    assert {:headers, @stream_id, :fin, :head_fin, block} = receive_stream_frame(socket)
    {trailers, _decoder} = :cow_hpack.decode(block, decoder)
    assert {"grpc-status", "0"} in trailers
    assert_receive {:provider_transport_finished, :ok}, @timeout
  end

  defp assert_connection_responds(socket) do
    :ok = :gen_tcp.send(socket, :cow_http2.ping(42))
    assert {:ping_ack, 42} = next_frame(socket, &match?({:ping_ack, _}, &1))
  end

  defp receive_stream_frame(socket) do
    next_frame(socket, fn frame ->
      is_tuple(frame) and tuple_size(frame) > 1 and elem(frame, 1) == @stream_id and
        elem(frame, 0) in [:headers, :data, :rst_stream]
    end)
  end

  defp next_frame(socket, filter) do
    frame = receive_frame(socket)
    if filter.(frame), do: frame, else: next_frame(socket, filter)
  end

  defp receive_frame(socket) do
    assert {:ok, <<size::24, _rest::binary>> = header} = :gen_tcp.recv(socket, 9, @timeout)
    assert {:ok, frame, <<>>} = :cow_http2.parse(header <> receive_payload(socket, size))
    frame
  end

  defp receive_payload(_socket, 0), do: <<>>

  defp receive_payload(socket, size) do
    assert {:ok, payload} = :gen_tcp.recv(socket, size, @timeout)
    payload
  end
end
