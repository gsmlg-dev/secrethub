defmodule SecretHub.Agent.Kubernetes.Verifier do
  @moduledoc "Reviews a workload token and verifies its live Pod, node, service account and projection."

  alias SecretHub.Agent.Kubernetes.{Client, Profile}
  alias SecretHub.Shared.Kubernetes.{Projection, StrictJSON, WorkloadRequest}

  @review_api "authentication.k8s.io/v1"
  @review_path "/apis/#{@review_api}/tokenreviews"
  @class_api "secrets-store.csi.x-k8s.io/v1"
  @driver "secrets-store.csi.k8s.io"
  @provider "secrethub"
  @namespace_key "csi.storage.k8s.io/pod.namespace"
  @pod_name_key "csi.storage.k8s.io/pod.name"
  @pod_uid_key "csi.storage.k8s.io/pod.uid"
  @service_account_key "csi.storage.k8s.io/serviceAccount.name"
  @class_key "secretProviderClass"
  @extra_prefix "authentication.kubernetes.io/"
  @assertion_seconds 30
  @max_token_size 16 * 1024
  @request_timeout_ms 3_000
  @verification_timeout_ms 12_000

  def verify(profile, metadata, token, token_expiry, projection, opts \\ [])

  def verify(%Profile{} = profile, metadata, token, %DateTime{} = token_expiry, projection, opts)
      when is_map(metadata) do
    started = System.monotonic_time()
    now = Keyword.get(opts, :now, &DateTime.utc_now/0)
    request = Keyword.get(opts, :request, &Client.request/5)
    max_deadline = monotonic_ms() + @verification_timeout_ms
    deadline = min(Keyword.get(opts, :deadline, max_deadline), max_deadline)

    result = do_verify(profile, metadata, token, token_expiry, projection, now, request, deadline)

    :telemetry.execute(
      [:secrethub, :agent, :kubernetes, :verification],
      %{duration: System.monotonic_time() - started},
      verification_result(result)
    )

    result
  end

  def verify(_, _, _, _, _, _), do: {:error, :invalid_workload}

  defp do_verify(profile, metadata, token, token_expiry, projection, now, request, deadline) do
    with {:ok, refs} <- pod_references(metadata),
         :ok <- check_token(token, token_expiry, now.()),
         {:ok, review} <- review(profile, token, request, deadline),
         {:ok, identity, jwt_expiry} <- identity(profile, refs, metadata, review, token, now.()),
         lookup = live_lookup(profile, refs, request, deadline),
         {:ok, volumes} <- live_pod(lookup, identity, profile.node_name),
         :ok <- live_service_account(lookup, identity),
         :ok <- live_node(lookup, profile),
         :ok <- live_projection(lookup, refs, volumes, projection),
         :ok <- check_deadline(deadline) do
      assertion(profile, identity, now.(), earlier(token_expiry, jwt_expiry))
    end
  end

  defp pod_references(%{
         @namespace_key => namespace,
         @pod_name_key => pod,
         @pod_uid_key => uid,
         @class_key => class
       }) do
    with true <- WorkloadRequest.namespace?(namespace),
         true <- WorkloadRequest.pod_name?(pod),
         true <- WorkloadRequest.uid?(uid),
         true <- WorkloadRequest.pod_name?(class) do
      {:ok, %{namespace: namespace, pod: pod, pod_uid: uid, class: class}}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  defp pod_references(_), do: {:error, :invalid_workload}

  defp check_token(token, expires_at, now)
       when is_binary(token) and byte_size(token) in 1..@max_token_size do
    if String.valid?(token) and DateTime.compare(expires_at, now) == :gt,
      do: :ok,
      else: {:error, :invalid_workload}
  end

  defp check_token(_, _, _), do: {:error, :invalid_workload}

  defp review(profile, token, request, deadline) do
    payload = %{
      "apiVersion" => @review_api,
      "kind" => "TokenReview",
      "spec" => %{"token" => token, "audiences" => [profile.audience]}
    }

    case send_request(profile, request, :post, @review_path, payload, deadline) do
      {:ok,
       %{
         "apiVersion" => @review_api,
         "kind" => "TokenReview",
         "status" => %{"authenticated" => true} = status
       }} ->
        with audiences when is_list(audiences) <- status["audiences"],
             true <- profile.audience in audiences and status["error"] in [nil, ""],
             %{"username" => user, "uid" => uid} <- status["user"],
             true <- WorkloadRequest.uid?(uid) do
          {:ok, %{user: user, uid: uid, extra: Map.get(status["user"], "extra", %{})}}
        else
          _ -> {:error, :invalid_workload}
        end

      {:ok, %{"apiVersion" => @review_api, "kind" => "TokenReview"}} ->
        {:error, :invalid_workload}

      {:error, :reviewer_unauthorized} = error ->
        error

      _ ->
        {:error, :kubernetes_unavailable}
    end
  end

  # The signed claims are interpreted only after the API has accepted this exact token.
  defp identity(profile, refs, metadata, review, token, now) do
    with {:ok, %{"aud" => audience, "exp" => exp, "sub" => subject, "kubernetes.io" => bound}} <-
           jwt_claims(token),
         true <- matching_audience?(audience, profile.audience),
         true <- is_integer(exp),
         {:ok, jwt_expiry} <- DateTime.from_unix(exp),
         :gt <- DateTime.compare(jwt_expiry, now),
         {:ok, identity} <- bound_identity(bound, refs, profile),
         true <- valid_subject?(identity, subject, review, metadata),
         true <- matching_review_extras?(review.extra, refs, profile) do
      {:ok, identity, jwt_expiry}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  defp jwt_claims(token) do
    with [header, payload, signature] <- :binary.split(token, ".", [:global]),
         true <- signature != "",
         {:ok, %{} = _header} <- jwt_object(header) do
      jwt_object(payload)
    else
      _ -> {:error, :invalid_workload}
    end
  end

  defp jwt_object(segment) do
    with {:ok, bytes} <- Base.url_decode64(segment, padding: false),
         {:ok, %{} = object} <- StrictJSON.decode(bytes, @max_token_size) do
      {:ok, object}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  defp matching_audience?(audiences, expected) when is_list(audiences), do: expected in audiences
  defp matching_audience?(audience, expected), do: audience == expected

  defp bound_identity(
         %{
           "namespace" => namespace,
           "serviceaccount" => %{"name" => account, "uid" => uid},
           "pod" => %{"name" => pod, "uid" => pod_uid}
         } =
           bound,
         %{namespace: namespace, pod: pod, pod_uid: pod_uid} = refs,
         profile
       ) do
    with true <- WorkloadRequest.service_account_name?(account),
         true <- WorkloadRequest.uid?(uid),
         true <-
           not Map.has_key?(bound, "secret") and matching_bound_node?(bound["node"], profile) do
      {:ok, Map.merge(refs, %{account: account, account_uid: uid})}
    else
      _ -> {:error, :invalid_workload}
    end
  end

  defp bound_identity(_, _, _), do: {:error, :invalid_workload}

  defp matching_bound_node?(nil, _profile), do: true

  defp matching_bound_node?(%{"name" => name, "uid" => uid}, %Profile{
         node_name: name,
         node_uid: uid
       }),
       do: true

  defp matching_bound_node?(_, _), do: false

  defp valid_subject?(identity, subject, review, metadata) do
    expected = "system:serviceaccount:#{identity.namespace}:#{identity.account}"

    subject == expected and review.user == expected and review.uid == identity.account_uid and
      Map.get(metadata, @service_account_key, identity.account) == identity.account
  end

  defp matching_review_extras?(extra, refs, profile) when is_map(extra) do
    Enum.all?(
      [
        {"pod-name", refs.pod},
        {"pod-uid", refs.pod_uid},
        {"node-name", profile.node_name},
        {"node-uid", profile.node_uid}
      ],
      fn {key, value} -> Map.get(extra, @extra_prefix <> key, [value]) == [value] end
    )
  end

  defp matching_review_extras?(_, _, _), do: false

  defp live_lookup(profile, refs, request, deadline) do
    paths = %{
      pod: "/api/v1/namespaces/#{refs.namespace}/pods/#{refs.pod}",
      node: "/api/v1/nodes/#{profile.node_name}",
      class:
        "/apis/#{@class_api}/namespaces/#{refs.namespace}/secretproviderclasses/#{refs.class}"
    }

    fn
      {:service_account, account} ->
        path = "/api/v1/namespaces/#{refs.namespace}/serviceaccounts/#{account}"
        send_request(profile, request, :get, path, nil, deadline)

      type ->
        send_request(profile, request, :get, Map.fetch!(paths, type), nil, deadline)
    end
  end

  defp live_pod(lookup, %{namespace: namespace, pod: name, pod_uid: uid, account: account}, node) do
    with {:ok,
          %{
            "spec" => %{
              "nodeName" => ^node,
              "serviceAccountName" => ^account,
              "volumes" => volumes
            }
          } = pod} <- lookup.(:pod),
         true <- live_metadata?(pod, "v1", "Pod", namespace, name, uid),
         true <- active_pod?(pod) do
      {:ok, volumes}
    else
      lookup_error -> resource_error(lookup_error, :invalid_workload)
    end
  end

  defp active_pod?(%{"status" => %{"phase" => phase}}), do: phase not in ["Failed", "Succeeded"]
  defp active_pod?(_), do: true

  defp live_service_account(lookup, %{namespace: namespace, account: name, account_uid: uid}),
    do: live_resource(lookup.({:service_account, name}), "ServiceAccount", namespace, name, uid)

  defp live_node(lookup, %Profile{node_name: name, node_uid: uid}),
    do: live_resource(lookup.(:node), "Node", nil, name, uid)

  defp live_resource(result, kind, namespace, name, uid) do
    with {:ok, object} <- result,
         true <- live_metadata?(object, "v1", kind, namespace, name, uid) do
      :ok
    else
      lookup_error -> resource_error(lookup_error, :invalid_workload)
    end
  end

  defp live_metadata?(
         %{
           "kind" => kind,
           "apiVersion" => api,
           "metadata" => %{"name" => name, "uid" => actual_uid} = metadata
         },
         api,
         kind,
         namespace,
         name,
         uid
       ) do
    metadata["namespace"] == namespace and is_nil(metadata["deletionTimestamp"]) and
      WorkloadRequest.uid?(actual_uid) and (is_nil(uid) or uid == actual_uid)
  end

  defp live_metadata?(_, _, _, _, _, _), do: false

  defp live_projection(lookup, %{class: class, namespace: namespace}, volumes, requested)
       when is_list(volumes) do
    matching = Enum.filter(volumes, &class_reference?(&1, class))

    with [_ | _] <- matching,
         {:ok,
          %{"spec" => %{"provider" => @provider, "parameters" => parameters} = spec} = object} <-
           lookup.(:class),
         true <- live_metadata?(object, @class_api, "SecretProviderClass", namespace, class, nil),
         true <- Map.get(spec, "secretObjects", []) == [],
         {:ok, ^requested} <- Projection.parse_parameters(parameters),
         true <- Enum.all?(matching, &valid_volume?(&1, parameters)) do
      :ok
    else
      lookup_error -> resource_error(lookup_error, :projection_invalid)
    end
  end

  defp live_projection(_, _, _, _), do: {:error, :projection_invalid}

  defp class_reference?(
         %{"csi" => %{"driver" => @driver, "volumeAttributes" => %{@class_key => class}}},
         class
       ),
       do: true

  defp class_reference?(_, _), do: false

  defp valid_volume?(
         %{"csi" => %{"readOnly" => true, "volumeAttributes" => attrs} = csi},
         parameters
       ) do
    not Map.has_key?(csi, "nodePublishSecretRef") and
      Enum.all?(attrs, fn
        {@class_key, _class} -> true
        {key, value} -> is_binary(value) and Map.get(parameters, key) == value
      end)
  end

  defp valid_volume?(_, _), do: false

  defp resource_error({:error, reason} = error, _invalid)
       when reason in [:kubernetes_unavailable, :reviewer_unauthorized],
       do: error

  defp resource_error(_, invalid), do: {:error, invalid}

  defp send_request(profile, request, method, path, body, deadline) do
    with :ok <- check_deadline(deadline) do
      request.(profile, method, path, body, min(monotonic_ms() + @request_timeout_ms, deadline))
    end
  end

  defp assertion(profile, identity, verified_at, token_expiry) do
    expires_at = earlier(DateTime.add(verified_at, @assertion_seconds, :second), token_expiry)

    if DateTime.compare(expires_at, verified_at) == :gt do
      {:ok,
       %{
         "cluster_id" => profile.cluster_id,
         "node_name" => profile.node_name,
         "node_uid" => profile.node_uid,
         "namespace" => identity.namespace,
         "service_account_name" => identity.account,
         "service_account_uid" => identity.account_uid,
         "pod_name" => identity.pod,
         "pod_uid" => identity.pod_uid,
         "verified_at" => DateTime.to_iso8601(verified_at),
         "expires_at" => DateTime.to_iso8601(expires_at)
       }}
    else
      {:error, :invalid_workload}
    end
  end

  defp earlier(left, right), do: if(DateTime.compare(left, right) == :gt, do: right, else: left)
  defp verification_result({:ok, _assertion}), do: %{result: :ok}
  defp verification_result({:error, reason}), do: %{result: :error, reason: reason}

  defp check_deadline(deadline) do
    if monotonic_ms() < deadline, do: :ok, else: {:error, :kubernetes_unavailable}
  end

  defp monotonic_ms, do: System.monotonic_time(:millisecond)
end
