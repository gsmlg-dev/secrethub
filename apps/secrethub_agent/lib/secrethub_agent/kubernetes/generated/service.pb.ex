# Generated from the Apache-2.0 upstream proto in priv/kubernetes/service.proto.
# The provider ships the service and message bindings. The client stub is omitted.
defmodule SecretHub.Agent.Kubernetes.V1alpha1.VersionRequest do
  @moduledoc false

  use Protobuf,
    full_name: "v1alpha1.VersionRequest",
    protoc_gen_elixir_version: "0.17.1",
    syntax: :proto3

  field(:version, 1, type: :string)
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.VersionResponse do
  @moduledoc false

  use Protobuf,
    full_name: "v1alpha1.VersionResponse",
    protoc_gen_elixir_version: "0.17.1",
    syntax: :proto3

  field(:version, 1, type: :string)
  field(:runtime_name, 2, type: :string, json_name: "runtimeName")
  field(:runtime_version, 3, type: :string, json_name: "runtimeVersion")
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.MountRequest do
  @moduledoc false

  use Protobuf,
    full_name: "v1alpha1.MountRequest",
    protoc_gen_elixir_version: "0.17.1",
    syntax: :proto3

  field(:attributes, 1, type: :string)
  field(:secrets, 2, type: :string)
  field(:target_path, 3, type: :string, json_name: "targetPath")
  field(:permission, 4, type: :string)

  field(:current_object_version, 5,
    repeated: true,
    type: SecretHub.Agent.Kubernetes.V1alpha1.ObjectVersion,
    json_name: "currentObjectVersion"
  )
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.MountResponse do
  @moduledoc false

  use Protobuf,
    full_name: "v1alpha1.MountResponse",
    protoc_gen_elixir_version: "0.17.1",
    syntax: :proto3

  field(:object_version, 1,
    repeated: true,
    type: SecretHub.Agent.Kubernetes.V1alpha1.ObjectVersion,
    json_name: "objectVersion"
  )

  field(:error, 2, type: SecretHub.Agent.Kubernetes.V1alpha1.Error)
  field(:files, 3, repeated: true, type: SecretHub.Agent.Kubernetes.V1alpha1.File)
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.File do
  @moduledoc false

  use Protobuf, full_name: "v1alpha1.File", protoc_gen_elixir_version: "0.17.1", syntax: :proto3

  field(:path, 1, type: :string)
  field(:mode, 2, type: :int32)
  field(:contents, 3, type: :bytes)
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.ObjectVersion do
  @moduledoc false

  use Protobuf,
    full_name: "v1alpha1.ObjectVersion",
    protoc_gen_elixir_version: "0.17.1",
    syntax: :proto3

  field(:id, 1, type: :string)
  field(:version, 2, type: :string)
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.Error do
  @moduledoc false

  use Protobuf, full_name: "v1alpha1.Error", protoc_gen_elixir_version: "0.17.1", syntax: :proto3

  field(:code, 1, type: :string)
end

defmodule SecretHub.Agent.Kubernetes.V1alpha1.CSIDriverProvider.Service do
  @moduledoc false

  use GRPC.Service, name: "v1alpha1.CSIDriverProvider", protoc_gen_elixir_version: "0.17.1"

  rpc(
    :Version,
    SecretHub.Agent.Kubernetes.V1alpha1.VersionRequest,
    SecretHub.Agent.Kubernetes.V1alpha1.VersionResponse
  )

  rpc(
    :Mount,
    SecretHub.Agent.Kubernetes.V1alpha1.MountRequest,
    SecretHub.Agent.Kubernetes.V1alpha1.MountResponse
  )
end
