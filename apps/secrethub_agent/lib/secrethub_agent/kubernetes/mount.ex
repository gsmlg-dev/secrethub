defmodule SecretHub.Agent.Kubernetes.Mount do
  @moduledoc false

  alias SecretHub.Agent.AccessAudit.Journal
  alias SecretHub.Agent.Connection
  alias SecretHub.Agent.Kubernetes.{MountAudit, MountRequest, Transport, Verifier}
  alias SecretHub.Agent.Kubernetes.V1alpha1.{File, MountResponse, ObjectVersion}
  alias SecretHub.Shared.Kubernetes.{Projection, WorkloadRequest}

  @budget 30_000
  @core_budget 3_000
  @max_response 1024 * 1024
  @max_integer 9_007_199_254_740_991
  @reason_strings %{
    "audit_unavailable" => :audit_unavailable,
    "authorization_unavailable" => :authorization_unavailable,
    "binding_denied" => :binding_denied,
    "capability_unavailable" => :capability_unavailable,
    "certificate_invalid" => :certificate_invalid,
    "disabled" => :disabled,
    "expired" => :expired,
    "invalid_identity" => :invalid_identity,
    "invalid_principal" => :invalid_principal,
    "invalid_request" => :invalid_request,
    "invalid_workload" => :invalid_workload,
    "not_found" => :not_found,
    "permission_denied" => :permission_denied,
    "revoked" => :revoked,
    "sealed" => :sealed,
    "secret_not_found" => :secret_not_found,
    "unauthorized" => :unauthorized
  }

  def sessions, do: SecretHub.Agent.Kubernetes.MountSessions

  def run(request, profile, opts) do
    started = System.monotonic_time(:millisecond)
    deadline = min(started + @budget, Keyword.get(opts, :deadline) || started + @budget)
    deps = opts |> Map.new() |> Map.put(:started, started)
    mount = start_mount(request, profile, deps, deadline)
    if mount != :pending, do: measure(:mount, started, mount)
    mount
  end

  defp start_mount(request, profile, deps, deadline) when is_map(profile) do
    route = Map.get(deps, :route, &Connection.kubernetes_route/0)

    with true <- time_left(deadline) > 0,
         {:ok, {_channel, _generation, agent_id}} <- route.(),
         {:ok, audit} <- audit_session(deps, agent_id, deadline) do
      with {:ok, projection} <- prepare_request(request, profile, audit, deps, deadline) do
        deliver(projection, audit, deps, deadline)
      end
      |> finish(audit, deadline)
    else
      false -> {:error, :timeout}
      {:error, reason} -> {:error, reason}
    end
  end

  defp start_mount(_request, _profile, _deps, _deadline), do: {:error, :kubernetes_unavailable}

  defp audit_session(deps, agent_id, deadline) do
    session_opts = [
      journal: Map.get(deps, :journal, Journal),
      owner: self(),
      agent_id: agent_id,
      deadline: deadline,
      started: deps.started,
      transport: Map.get(deps, :transport)
    ]

    case DynamicSupervisor.start_child(
           Map.get(deps, :sessions, sessions()),
           {MountAudit, session_opts}
         ) do
      {:ok, _} = result -> result
      {:error, :max_children} -> {:error, :rate_limited}
      _ -> {:error, :audit_unavailable}
    end
  catch
    :exit, _ -> {:error, :audit_unavailable}
  end

  defp prepare_request(request, profile, audit, deps, deadline) do
    case MountRequest.parse(request, profile.audience) do
      {:ok, parsed} ->
        authorize_projection(parsed, profile, audit, deps, deadline)

      {:error, _} = invalid ->
        with :ok <- MountAudit.call(audit, {:reserve, [nil]}, deadline), do: invalid
    end
  end

  defp authorize_projection(parsed, profile, audit, deps, deadline) do
    verify = Map.get(deps, :verify, &Verifier.verify/6)
    paths = Enum.map(parsed.projection, & &1.path)

    with :ok <- MountAudit.call(audit, {:reserve, paths}, deadline),
         {:ok, assertion} <-
           timed(:verify, fn ->
             verify.(profile, parsed.metadata, parsed.token, parsed.expiry, parsed.projection,
               deadline: deadline
             )
           end),
         {:ok, _normalized} <- WorkloadRequest.validate_assertion(assertion),
         :ok <- MountAudit.call(audit, {:verified, assertion}, deadline) do
      {:ok, {parsed.projection, assertion}}
    end
  end

  defp deliver({projection, assertion}, audit, deps, deadline) do
    read = Map.get(deps, :read, &Connection.get_static_secret_for_workload/2)

    with {:ok, response} <- fetch_projection(projection, assertion, read, audit, deadline),
         true <- response |> Protobuf.encode_to_iodata() |> IO.iodata_length() <= @max_response,
         :ok <- MountAudit.call(audit, :prepare, deadline),
         :ok <- check_deadline(deadline),
         :ok <- MountAudit.call(audit, :sending, deadline),
         :ok <- Transport.watch(Map.get(deps, :transport), audit) do
      deps.send_response.(response)
    else
      false -> {:error, :projection_invalid}
      {:error, reason} -> {:error, reason}
    end
  end

  defp fetch_projection(projection, assertion, read, audit, deadline) do
    Enum.reduce_while(projection, {:ok, [], [], 0}, fn source, {:ok, files, versions, total} ->
      remaining = Projection.max_contents() - total

      case fetch_source(source, assertion, read, audit, deadline, remaining) do
        {:ok, file_set, version} ->
          total = total + Enum.sum(Enum.map(file_set, &byte_size(&1.contents)))
          {:cont, {:ok, Enum.reverse(file_set, files), [version | versions], total}}

        {:error, _} = error ->
          {:halt, error}
      end
    end)
    |> case do
      {:ok, files, versions, _} ->
        {:ok, %MountResponse{files: Enum.reverse(files), object_version: Enum.reverse(versions)}}

      error ->
        error
    end
  end

  defp fetch_source(source, assertion, read, audit, deadline, remaining) do
    with {:ok, ids} <- MountAudit.call(audit, {:attempt, source.path}, deadline),
         timeout when timeout > 0 <- min(time_left(deadline), @core_budget),
         {:ok, result} <-
           timed(:core_read, fn -> read.(payload(assertion, source.path, ids), timeout) end),
         {:ok, evidence, object} <- generation(source.path, result),
         :ok <- MountAudit.call(audit, {:fetched, source.path, evidence}, deadline),
         {:ok, files} <- Projection.render(source, result["value"], remaining) do
      {:ok, Enum.map(files, &struct!(File, &1)), object}
    else
      {:error, reason} -> {:error, read_reason(reason)}
      _ -> {:error, :timeout}
    end
  end

  defp payload(assertion, path, ids) do
    Map.merge(assertion, %{
      "path" => path,
      "audit_request_id" => ids.request_id,
      "audit_attempt_id" => ids.attempt_id
    })
  end

  defp generation(
         path,
         %{
           "value" => value,
           "value_format" => format,
           "version" => version,
           "revision" => revision,
           "workload_binding_id" => binding,
           "workload_binding_revision" => binding_revision,
           "audit_event_id" => event
         } = response
       )
       when map_size(response) == 7 and is_map(value) and format in ["structured", "text"] do
    if valid_evidence?(binding, event, [version, revision, binding_revision]) do
      evidence = %{core_event_id: event, workload_binding_id: binding, secret_version: version}
      {:ok, evidence, %ObjectVersion{id: "static:" <> path, version: "v#{version}:r#{revision}"}}
    else
      {:error, :response_error}
    end
  end

  defp generation(_, _), do: {:error, :response_error}

  defp valid_evidence?(binding, event, revisions) do
    WorkloadRequest.uuid?(binding) and WorkloadRequest.uuid?(event) and
      Enum.all?(revisions, fn revision -> is_integer(revision) and revision in 1..@max_integer end)
  end

  defp read_reason(%{"reason" => value}) when is_binary(value),
    do: Map.get(@reason_strings, String.downcase(value), :internal_error)

  defp read_reason(:not_connected), do: :core_unavailable

  defp read_reason(value)
       when value in [
              :audit_unavailable,
              :capability_unavailable,
              :core_unavailable,
              :projection_invalid,
              :response_error,
              :timeout
            ],
       do: value

  defp read_reason(_), do: :internal_error

  defp finish(:pending, _audit, _deadline), do: :pending

  defp finish(result, audit, deadline) do
    case MountAudit.call(audit, {:finish, result}, deadline) do
      :ok -> result
      {:error, reason} -> {:error, reason}
    end
  end

  defp time_left(deadline), do: deadline - System.monotonic_time(:millisecond)

  @doc false
  def transport_observation(started, result), do: measure(:mount, started, result)

  defp check_deadline(deadline) do
    if time_left(deadline) > 0, do: :ok, else: {:error, :timeout}
  end

  defp timed(stage, fun) do
    started = System.monotonic_time(:millisecond)
    result = fun.()
    measure(stage, started, result)
    result
  end

  defp measure(stage, started, result) do
    reason =
      case result do
        :ok -> :ok
        {:ok, _} -> :ok
        {:error, err} when stage == :verify -> err
        {:error, err} when stage == :core_read -> read_reason(err)
        {:error, err} -> err
      end

    :telemetry.execute(
      [:secrethub, :agent, :kubernetes, stage, :stop],
      %{count: 1, duration_ms: max(System.monotonic_time(:millisecond) - started, 0)},
      %{reason: reason}
    )
  end
end
