defmodule SecretHub.Core.Agents.Enrollment do
  @moduledoc """
  Pending HTTPS Agent enrollment workflow.
  """

  import Ecto.Query

  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Core.AuthorizationVersions
  alias SecretHub.Core.Operator.Push.Outbox
  alias SecretHub.Core.PKI
  alias SecretHub.Core.Repo
  alias SecretHub.Shared.Crypto.AgentCSRProof
  alias SecretHub.Shared.Schemas.{Agent, AgentEnrollment, Certificate}
  alias X509.Certificate.Extension

  @pending_ttl_seconds 24 * 60 * 60
  @default_presence_timeout_ms 10_000
  @max_ssh_host_public_key_bytes 16 * 1024
  @presence_statuses [:pending_registered, :approved_waiting_for_csr]
  @stale_cleanup_statuses [:pending_registered]
  @pending_list_statuses [:pending_registered]
  @blocked_reenrollment_agent_statuses [:revoked, :suspended]
  @agent_finalize_failure_statuses [
    :certificate_issued,
    :connect_info_delivered,
    :trusted_connecting
  ]
  @finalize_success_statuses [
    :certificate_issued,
    :connect_info_delivered,
    :trusted_connecting,
    :trusted_connected
  ]
  @finalize_failure_statuses [:certificate_issued, :connect_info_delivered, :trusted_connecting]

  def create_pending(attrs, source_ip \\ nil) do
    pending_token = new_pending_token()

    attrs =
      attrs
      |> atomize_keys()
      |> Map.put(:source_ip, source_ip)
      |> Map.put(:pending_token_hash, hash_token(pending_token))
      |> Map.put(:expires_at, seconds_from_now(@pending_ttl_seconds))

    with {:ok, attrs} <- validate_ssh_host_public_key(attrs),
         {:ok, enrollment} <-
           %AgentEnrollment{}
           |> AgentEnrollment.pending_changeset(attrs)
           |> Outbox.insert("agent") do
      {:ok, %{enrollment: enrollment, pending_token: pending_token}}
    else
      {:error, %Ecto.Changeset{} = changeset} -> {:error, changeset}
    end
  end

  def authorize(enrollment_id, pending_token) do
    with %AgentEnrollment{} = enrollment <- Repo.get(AgentEnrollment, enrollment_id),
         :ok <- verify_token(enrollment, pending_token) do
      {:ok, enrollment}
    else
      nil -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  def status(enrollment_id, pending_token) do
    with {:ok, enrollment} <- authorize(enrollment_id, pending_token),
         :ok <- verify_not_expired(enrollment) do
      enrollment = touch_presence(enrollment)
      {:ok, status_payload(enrollment)}
    end
  end

  def approve(enrollment_id, operator_id) do
    decide(enrollment_id, &approve_locked(&1, operator_id))
  end

  # Same row and host lock order for Web decisions and signed mobile previews.
  # Distinct registrations for a new fingerprint must also serialize before
  # there is an Agent row to lock.
  def lock_pending(id) do
    AuthorizationVersions.lock_global()

    case Repo.one(from(e in AgentEnrollment, where: e.id == ^id, lock: "FOR UPDATE")) do
      %AgentEnrollment{status: :pending_registered} = enrollment ->
        fp = enrollment.ssh_host_key_fingerprint
        Repo.query!("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))", [fp])
        Repo.one(from(a in Agent, where: a.ssh_host_key_fingerprint == ^fp, lock: "FOR UPDATE"))
        {:ok, enrollment}

      nil ->
        {:error, :not_found}

      _ ->
        {:error, :invalid_status}
    end
  end

  defp decide(id, fun) do
    Repo.transaction(fn ->
      with {:ok, enrollment} <- lock_pending(id),
           {:ok, saved} <- fun.(enrollment) do
        saved
      else
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp approve_locked(enrollment, operator_id) do
    with :ok <- verify_not_expired(enrollment),
         {:ok, _ca} <- PKI.Issuer.active_signing_ca(),
         {:ok, agent} <- create_or_reuse_agent(enrollment),
         required_fields <- required_csr_fields(enrollment, agent.agent_id) do
      enrollment
      |> AgentEnrollment.changeset(%{
        status: :approved_waiting_for_csr,
        agent_id: agent.agent_id,
        approved_by: operator_id,
        approved_at: now(),
        required_csr_fields: required_fields
      })
      |> Repo.update()
    else
      nil -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  def reject(enrollment_id, operator_id, reason \\ "rejected") do
    update_decision(enrollment_id, %{
      status: :rejected,
      rejected_by: operator_id,
      rejected_at: now(),
      last_error: %{"reason" => reason}
    })
  end

  def expire(enrollment_id) do
    update_decision(enrollment_id, %{status: :expired, last_error: %{"reason" => "expired"}})
  end

  def reset(enrollment_id) do
    update_decision(enrollment_id, %{
      status: :pending_registered,
      agent_id: nil,
      required_csr_fields: %{},
      csr_pem: nil,
      last_error: nil,
      approved_by: nil,
      approved_at: nil,
      rejected_by: nil,
      rejected_at: nil,
      expires_at: seconds_from_now(@pending_ttl_seconds)
    })
  end

  def submit_csr(enrollment_id, pending_token, payload) do
    with {:ok, enrollment} <- authorize(enrollment_id, pending_token),
         :ok <- verify_not_expired(enrollment),
         :ok <- verify_status(enrollment, [:approved_waiting_for_csr, :csr_invalid]) do
      submit_authorized_csr(enrollment, payload)
    end
  end

  defp submit_authorized_csr(enrollment, payload) do
    with {:ok, csr_pem, proof} <- csr_submission(payload),
         {:ok, ssh_host_public_key} <- decode_enrollment_ssh_public_key(enrollment),
         :ok <- verify_enrollment_host_fingerprint(enrollment, ssh_host_public_key),
         :ok <- verify_csr_proof(enrollment, ssh_host_public_key, csr_pem, proof),
         {:ok, csr} <- PKI.CSR.parse(csr_pem),
         :ok <- verify_csr_identity(enrollment, csr, ssh_host_public_key),
         :ok <- verify_agent_can_receive_certificate(enrollment.agent_id) do
      issue_certificate(enrollment, csr_pem, csr)
    else
      {:error, reason}
      when reason in [
             :not_found,
             :expired,
             :invalid_pending_token,
             :invalid_status,
             :missing_proof,
             :invalid_host_public_key,
             :host_public_key_mismatch,
             :unsupported_key_algorithm,
             :agent_not_found,
             :agent_reenrollment_blocked
           ] ->
        {:error, reason}

      {:error, reason} ->
        mark_csr_invalid(enrollment, reason)
    end
  end

  def connect_info(enrollment_id, pending_token) do
    with {:ok, enrollment} <- authorize(enrollment_id, pending_token),
         :ok <- verify_not_expired(enrollment),
         :ok <- verify_status(enrollment, [:certificate_issued, :connect_info_delivered]) do
      endpoint = Application.get_env(:secrethub_web, :agent_trusted_endpoint)
      server_name = endpoint && URI.parse(endpoint).host

      enrollment
      |> AgentEnrollment.changeset(%{status: :connect_info_delivered})
      |> Repo.update()
      |> case do
        {:ok, _} ->
          chain = ca_chain_pem()

          {:ok,
           %{
             trusted_websocket_endpoint: endpoint,
             expected_core_server_name: server_name,
             core_ca_cert_pem: chain,
             core_ca_fingerprint: ca_fingerprint(chain),
             heartbeat_interval_ms: 30_000,
             connect_timeout_ms: 10_000
           }}

        {:error, changeset} ->
          {:error, changeset}
      end
    end
  end

  def finalize(enrollment_id, pending_token, %{"status" => "trusted_connected"}) do
    with {:ok, enrollment} <- authorize(enrollment_id, pending_token) do
      finalize_success(enrollment)
    end
  end

  def finalize(enrollment_id, pending_token, %{
        "status" => "trusted_endpoint_failed",
        "error" => error
      }) do
    with {:ok, enrollment} <- authorize(enrollment_id, pending_token) do
      finalize_failure(enrollment, error)
    end
  end

  def finalize(_enrollment_id, _pending_token, _payload), do: {:error, :invalid_finalize_payload}

  def list_pending(opts \\ []) do
    cleanup_stale_pending(opts)

    AgentEnrollment
    |> where([e], e.status in ^@pending_list_statuses)
    |> order_by([e], desc: e.inserted_at)
    |> Repo.all()
  end

  def get_enrollment(id), do: Repo.get(AgentEnrollment, id)

  defp finalize_success(%AgentEnrollment{status: :finalized} = enrollment), do: {:ok, enrollment}

  defp finalize_success(%AgentEnrollment{status: status})
       when status not in @finalize_success_statuses,
       do: {:error, :invalid_status}

  defp finalize_success(%AgentEnrollment{id: enrollment_id} = enrollment) do
    with :ok <- verify_runtime_connected(enrollment) do
      case guarded_finalize_update(enrollment_id, @finalize_success_statuses,
             status: :finalized,
             last_error: nil
           ) do
        {:ok, enrollment} ->
          {:ok, enrollment}

        {:error, :invalid_status} ->
          case Repo.get(AgentEnrollment, enrollment_id) do
            %AgentEnrollment{status: :finalized} = enrollment -> {:ok, enrollment}
            %AgentEnrollment{} -> {:error, :invalid_status}
            nil -> {:error, :not_found}
          end
      end
    end
  end

  defp finalize_failure(%AgentEnrollment{id: enrollment_id}, error) do
    case guarded_finalize_update(enrollment_id, @finalize_failure_statuses,
           status: :trusted_endpoint_failed,
           last_error: error
         ) do
      {:ok, enrollment} ->
        mark_agent_trusted_endpoint_failed(enrollment)
        {:ok, enrollment}

      {:error, :invalid_status} ->
        case Repo.get(AgentEnrollment, enrollment_id) do
          %AgentEnrollment{status: :trusted_endpoint_failed} = enrollment -> {:ok, enrollment}
          %AgentEnrollment{} -> {:error, :invalid_status}
          nil -> {:error, :not_found}
        end
    end
  end

  defp verify_runtime_connected(%AgentEnrollment{id: enrollment_id, agent_id: agent_id})
       when is_binary(agent_id) do
    case Repo.get_by(Agent, agent_id: agent_id) do
      %Agent{status: :trusted_connected, certificate_id: certificate_id}
      when is_binary(certificate_id) ->
        with {:ok, connection} <- runtime_connection(agent_id),
             :ok <- verify_runtime_connection_certificate(connection, certificate_id) do
          verify_enrollment_certificate(enrollment_id, agent_id, certificate_id)
        end

      %Agent{} ->
        {:error, :runtime_not_connected}

      nil ->
        {:error, :agent_not_found}
    end
  end

  defp verify_runtime_connected(_enrollment), do: {:error, :runtime_not_connected}

  defp runtime_connection(agent_id) do
    if Process.whereis(ConnectionManager) do
      case ConnectionManager.get_connection(agent_id) do
        {:ok, connection} -> {:ok, connection}
        {:error, :not_connected} -> {:error, :runtime_not_connected}
      end
    else
      {:error, :runtime_not_connected}
    end
  catch
    :exit, _reason -> {:error, :runtime_not_connected}
  end

  defp verify_runtime_connection_certificate(
         %ConnectionManager{metadata: metadata},
         certificate_id
       ) do
    if metadata_value(metadata, :certificate_id) == certificate_id do
      :ok
    else
      {:error, :runtime_not_connected}
    end
  end

  defp verify_enrollment_certificate(enrollment_id, agent_id, certificate_id) do
    case Repo.get(Certificate, certificate_id) do
      %Certificate{
        cert_type: :agent_client,
        enrollment_id: ^enrollment_id,
        entity_id: ^agent_id,
        revoked: false,
        valid_until: valid_until
      } = certificate ->
        if DateTime.compare(valid_until, now()) == :gt and
             PKI.IssuancePolicy.trusted_leaf?(certificate) do
          :ok
        else
          {:error, :runtime_not_connected}
        end

      %Certificate{} ->
        {:error, :runtime_not_connected}

      nil ->
        {:error, :runtime_not_connected}
    end
  end

  defp metadata_value(metadata, key) when is_map(metadata) do
    Map.get(metadata, key) || Map.get(metadata, Atom.to_string(key))
  end

  defp mark_agent_trusted_endpoint_failed(%AgentEnrollment{id: enrollment_id, agent_id: agent_id})
       when is_binary(agent_id) do
    certificate_ids =
      Certificate
      |> where([c], c.enrollment_id == ^enrollment_id)
      |> where([c], c.entity_id == ^agent_id)
      |> where([c], c.cert_type == ^:agent_client)
      |> select([c], c.id)

    Agent
    |> where([a], a.agent_id == ^agent_id)
    |> where([a], a.status in ^@agent_finalize_failure_statuses)
    |> where([a], a.certificate_id in subquery(certificate_ids))
    |> Repo.update_all(set: [status: :trusted_endpoint_failed, updated_at: now()])

    :ok
  end

  defp mark_agent_trusted_endpoint_failed(_enrollment), do: :ok

  defp guarded_finalize_update(enrollment_id, allowed_statuses, attrs) do
    updates = Keyword.put(attrs, :updated_at, now())

    {count, _} =
      AgentEnrollment
      |> where([e], e.id == ^enrollment_id)
      |> where([e], e.status in ^allowed_statuses)
      |> Repo.update_all(set: updates)

    case count do
      1 -> {:ok, Repo.get!(AgentEnrollment, enrollment_id)}
      0 -> {:error, :invalid_status}
    end
  end

  defp issue_certificate(enrollment, csr_pem, csr) do
    # Keep the activation lock through both certificate insertion and Agent
    # binding. A concurrent reset or second submission must not issue a leaf.
    Repo.transact(fn ->
      AuthorizationVersions.lock_global()

      with {:ok, current} <- lock_submission(enrollment),
           {:ok, submitted} <- record_csr(current, csr_pem),
           {:ok, certificate} <- PKI.Issuer.issue_agent_certificate_from_csr(submitted, csr),
           {:ok, _agent} <- bind_agent_certificate(current.agent_id, certificate.id, current.id) do
        mark_certificate_issued(submitted, certificate)
      end
    end)
    |> case do
      {:ok, _} = ok -> ok
      {:error, reason} = error when reason in [:invalid_status, :expired] -> error
      {:error, :unsupported_key} -> mark_csr_invalid(enrollment, :unsupported_key)
      {:error, reason} -> mark_certificate_issue_failed(enrollment, csr_pem, reason)
    end
  end

  defp lock_submission(enrollment) do
    case Repo.one(from(e in AgentEnrollment, where: e.id == ^enrollment.id, lock: "FOR UPDATE")) do
      %AgentEnrollment{status: status} = current
      when status in [:approved_waiting_for_csr, :csr_invalid] ->
        with :ok <- verify_not_expired(current),
             :ok <- verify_submission_snapshot(current, enrollment) do
          {:ok, current}
        end

      _ ->
        {:error, :invalid_status}
    end
  end

  # Bind both the signed challenge and the authorization decision. A presence
  # heartbeat may change updated_at without invalidating the submission.
  defp verify_submission_snapshot(current, authorized) do
    fields = [
      :agent_id,
      :decision_revision,
      :pending_token_hash,
      :required_csr_fields,
      :ssh_host_key_fingerprint,
      :ssh_host_public_key,
      :expires_at
    ]

    if Map.take(current, fields) == Map.take(authorized, fields),
      do: :ok,
      else: {:error, :invalid_status}
  end

  defp record_csr(enrollment, csr_pem) do
    enrollment
    |> AgentEnrollment.changeset(%{status: :csr_submitted, csr_pem: csr_pem, last_error: nil})
    |> Repo.update()
  end

  defp mark_certificate_issued(enrollment, certificate) do
    enrollment
    |> AgentEnrollment.changeset(%{status: :certificate_issued, last_error: nil})
    |> Repo.update()
    |> case do
      {:ok, enrollment} -> {:ok, %{enrollment: enrollment, certificate: certificate}}
      error -> error
    end
  end

  defp bind_agent_certificate(agent_id, certificate_id, enrollment_id) do
    {count, _} =
      Agent
      |> where([a], a.agent_id == ^agent_id)
      |> where([a], a.status not in ^@blocked_reenrollment_agent_statuses)
      |> where([a], fragment("?->>? = ?", a.metadata, "current_enrollment_id", ^enrollment_id))
      |> Repo.update_all(
        set: [
          status: :certificate_issued,
          certificate_id: certificate_id,
          updated_at: now()
        ]
      )

    case count do
      1 ->
        {:ok, Repo.get_by!(Agent, agent_id: agent_id)}

      0 ->
        certificate_bind_error(agent_id)
    end
  end

  defp certificate_bind_error(agent_id) do
    case Repo.get_by(Agent, agent_id: agent_id) do
      %Agent{status: status} when status in @blocked_reenrollment_agent_statuses ->
        {:error, :agent_reenrollment_blocked}

      %Agent{} ->
        {:error, :agent_certificate_bind_conflict}

      nil ->
        {:error, :agent_not_found}
    end
  end

  defp mark_certificate_issue_failed(enrollment, csr_pem, reason) do
    attrs = %{
      status: :certificate_issue_failed,
      csr_pem: csr_pem,
      last_error: %{"reason" => inspect(reason)}
    }

    record_submission_failure(enrollment, attrs, {:certificate_issue_failed, reason})
  end

  defp mark_csr_invalid(enrollment, reason) do
    attrs = %{
      status: :csr_invalid,
      last_error: %{"reason" => "CSR invalid: #{inspect(reason)}"}
    }

    record_submission_failure(enrollment, attrs, :csr_invalid)
  end

  defp record_submission_failure(enrollment, attrs, reason) do
    Repo.transact(fn ->
      with {:ok, current} <- lock_submission(enrollment) do
        current |> AgentEnrollment.changeset(attrs) |> Repo.update()
      end
    end)
    |> case do
      {:ok, _} -> {:error, reason}
      {:error, _} = error -> error
    end
  end

  defp csr_submission(%{"csr_pem" => csr_pem, "ssh_proof" => proof}) when is_map(proof),
    do: {:ok, csr_pem, proof}

  defp csr_submission(%{"csr_pem" => _csr_pem}), do: {:error, :missing_proof}
  defp csr_submission(_payload), do: {:error, :missing_proof}

  defp decode_enrollment_ssh_public_key(%AgentEnrollment{ssh_host_public_key: public_key_text})
       when is_binary(public_key_text) do
    case :ssh_file.decode(public_key_text, :public_key) do
      [{public_key, _attrs}] -> {:ok, public_key}
      _other -> {:error, :invalid_host_public_key}
    end
  rescue
    _e -> {:error, :invalid_host_public_key}
  end

  defp decode_enrollment_ssh_public_key(_enrollment), do: {:error, :invalid_host_public_key}

  defp verify_enrollment_host_fingerprint(enrollment, ssh_host_public_key) do
    if PKI.CSR.ssh_fingerprint(ssh_host_public_key) == enrollment.ssh_host_key_fingerprint do
      :ok
    else
      {:error, :host_public_key_mismatch}
    end
  end

  defp verify_csr_proof(enrollment, ssh_host_public_key, csr_pem, proof) do
    case AgentCSRProof.verify(ssh_host_public_key, %{
           enrollment_id: enrollment.id,
           challenge: enrollment.required_csr_fields["challenge"],
           csr_pem: csr_pem,
           proof: proof
         }) do
      {:ok, _metadata} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_csr_identity(enrollment, csr, ssh_host_public_key) do
    with :ok <- verify_csr_tls_key_is_distinct(csr, ssh_host_public_key),
         :ok <- verify_csr_subject(enrollment, csr) do
      verify_csr_sans(enrollment, csr)
    end
  end

  defp verify_csr_tls_key_is_distinct(csr, ssh_host_public_key) do
    if X509.CSR.public_key(csr) == ssh_host_public_key do
      {:error, :tls_key_matches_ssh_host_key}
    else
      :ok
    end
  end

  defp verify_csr_subject(enrollment, csr) do
    expected_subject = enrollment.required_csr_fields["subject"] || %{}
    subject = X509.CSR.subject(csr)

    with :ok <- verify_csr_subject_attr(subject, "O", expected_subject["O"]) do
      verify_csr_subject_attr(subject, "CN", expected_subject["CN"])
    end
  end

  defp verify_csr_subject_attr(_subject, _attr, nil), do: :ok

  defp verify_csr_subject_attr(subject, attr, expected) do
    if X509.RDNSequence.get_attr(subject, attr) == [expected] do
      :ok
    else
      {:error, :csr_subject_mismatch}
    end
  end

  defp verify_csr_sans(enrollment, csr) do
    expected_sans = enrollment.required_csr_fields["san"] || %{}
    actual_sans = csr_sans(csr)

    with :ok <- verify_csr_san_values(actual_sans.uri, expected_sans["uri"]) do
      verify_csr_san_values(actual_sans.dns, expected_sans["dns"])
    end
  end

  defp verify_csr_san_values(_actual, nil), do: :ok

  defp verify_csr_san_values(actual, expected) do
    expected = expected |> List.wrap() |> Enum.sort()

    if Enum.sort(actual) == expected do
      :ok
    else
      {:error, :csr_san_mismatch}
    end
  end

  defp csr_sans(csr) do
    extension =
      csr
      |> X509.CSR.extension_request()
      |> Extension.find(:subject_alt_name)

    values = if extension, do: elem(extension, 3), else: []

    Enum.reduce(values, %{uri: [], dns: []}, fn
      {:uniformResourceIdentifier, value}, acc ->
        %{acc | uri: [to_string(value) | acc.uri]}

      {:dNSName, value}, acc ->
        %{acc | dns: [to_string(value) | acc.dns]}

      _other, acc ->
        acc
    end)
  end

  defp create_or_reuse_agent(enrollment) do
    case Repo.get_by(Agent, ssh_host_key_fingerprint: enrollment.ssh_host_key_fingerprint) do
      %Agent{status: status} when status in @blocked_reenrollment_agent_statuses ->
        {:error, :agent_reenrollment_blocked}

      %Agent{} = agent ->
        agent
        |> Ecto.Changeset.change(
          ssh_host_public_key: enrollment.ssh_host_public_key,
          metadata: current_enrollment_metadata(agent.metadata, enrollment)
        )
        |> Repo.update()

      nil ->
        agent_id = "agent-#{Ecto.UUID.generate()}"

        %Agent{}
        |> Agent.pki_registration_changeset(%{
          agent_id: agent_id,
          name: enrollment.hostname || agent_id,
          hostname: enrollment.hostname,
          fqdn: enrollment.fqdn,
          machine_id: enrollment.machine_id,
          ssh_host_key_algorithm: enrollment.ssh_host_key_algorithm,
          ssh_host_key_fingerprint: enrollment.ssh_host_key_fingerprint,
          ssh_host_public_key: enrollment.ssh_host_public_key,
          metadata: %{
            "os" => enrollment.os,
            "arch" => enrollment.arch,
            "agent_version" => enrollment.agent_version,
            "capabilities" => enrollment.capabilities || %{},
            "current_enrollment_id" => enrollment.id
          },
          status: :approved_waiting_for_csr
        })
        |> Repo.insert()
    end
  end

  defp current_enrollment_metadata(metadata, enrollment) when is_map(metadata) do
    Map.put(metadata, "current_enrollment_id", enrollment.id)
  end

  defp current_enrollment_metadata(_metadata, enrollment) do
    %{"current_enrollment_id" => enrollment.id}
  end

  defp verify_agent_can_receive_certificate(agent_id) do
    case Repo.get_by(Agent, agent_id: agent_id) do
      %Agent{status: status} when status in @blocked_reenrollment_agent_statuses ->
        {:error, :agent_reenrollment_blocked}

      %Agent{} ->
        :ok

      nil ->
        {:error, :agent_not_found}
    end
  end

  defp required_csr_fields(enrollment, agent_id) do
    uri_sans = [
      "urn:secrethub:agent:#{agent_id}",
      "urn:secrethub:hostkey-sha256:#{strip_sha256_prefix(enrollment.ssh_host_key_fingerprint)}"
    ]

    dns_sans =
      [enrollment.hostname, enrollment.fqdn]
      |> Enum.filter(&valid_dns?/1)
      |> Enum.uniq()

    %{
      "subject" => %{"O" => "SecretHub Agents", "CN" => agent_id},
      "san" => %{"uri" => uri_sans, "dns" => dns_sans},
      "challenge" => :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false),
      "key_usage" => ["digitalSignature"],
      "extended_key_usage" => ["clientAuth"],
      "validity" => %{"ttl_seconds" => certificate_ttl_seconds()}
    }
  end

  defp status_payload(enrollment) do
    payload = %{
      id: enrollment.id,
      status: enrollment.status,
      poll_interval_ms: 2_500
    }

    if enrollment.status == :approved_waiting_for_csr do
      Map.merge(payload, %{
        agent_id: enrollment.agent_id,
        required_csr_fields: enrollment.required_csr_fields,
        csr_submit_url: "/v1/agent/enrollments/#{enrollment.id}/csr"
      })
    else
      payload
    end
  end

  defp update_decision(enrollment_id, attrs) do
    decide(enrollment_id, fn enrollment ->
      enrollment
      |> AgentEnrollment.changeset(attrs)
      |> Ecto.Changeset.put_change(:decision_revision, enrollment.decision_revision + 1)
      |> Repo.update()
    end)
  end

  def presence_cutoff do
    ms =
      Application.get_env(
        :secrethub_core,
        :agent_pending_presence_timeout_ms,
        @default_presence_timeout_ms
      )

    DateTime.utc_now() |> DateTime.add(-ms, :millisecond) |> DateTime.truncate(:second)
  end

  defp cleanup_stale_pending(opts) do
    stale_after_ms =
      Keyword.get(
        opts,
        :stale_after_ms,
        Application.get_env(
          :secrethub_core,
          :agent_pending_presence_timeout_ms,
          @default_presence_timeout_ms
        )
      )

    cutoff =
      DateTime.utc_now()
      |> DateTime.add(-stale_after_ms, :millisecond)
      |> DateTime.truncate(:second)

    AgentEnrollment
    |> where([e], e.status in ^@stale_cleanup_statuses)
    |> where([e], e.updated_at < ^cutoff)
    |> Repo.delete_all()
  end

  defp touch_presence(%AgentEnrollment{status: status} = enrollment)
       when status in @presence_statuses do
    enrollment
    |> Ecto.Changeset.change()
    |> Ecto.Changeset.force_change(:updated_at, now())
    |> Repo.update()
    |> case do
      {:ok, updated} -> updated
      {:error, _changeset} -> enrollment
    end
  end

  defp touch_presence(enrollment), do: enrollment

  defp verify_token(%AgentEnrollment{pending_token_hash: hash}, pending_token)
       when is_binary(hash) and is_binary(pending_token) do
    if Plug.Crypto.secure_compare(hash, hash_token(pending_token)) do
      :ok
    else
      {:error, :invalid_pending_token}
    end
  end

  defp verify_token(_, _), do: {:error, :invalid_pending_token}

  defp verify_not_expired(enrollment) do
    if not DateTime.before?(now(), enrollment.expires_at) do
      {:error, :expired}
    else
      :ok
    end
  end

  defp verify_status(enrollment, allowed) do
    if enrollment.status in allowed, do: :ok, else: {:error, :invalid_status}
  end

  defp new_pending_token do
    :crypto.strong_rand_bytes(32) |> Base.url_encode64(padding: false)
  end

  defp hash_token(token), do: :crypto.hash(:sha256, token) |> Base.encode16(case: :lower)

  @allowed_request_keys ~w(
    hostname fqdn machine_id os arch agent_version ssh_host_key_algorithm
    ssh_host_key_fingerprint ssh_host_public_key capabilities
  )

  defp validate_ssh_host_public_key(%{ssh_host_public_key: public_key_text} = attrs)
       when is_binary(public_key_text) do
    case normalize_ssh_host_public_key(public_key_text) do
      {:ok, public_key, normalized_public_key} ->
        with :ok <- verify_ssh_host_key_algorithm(public_key, attrs[:ssh_host_key_algorithm]),
             :ok <- verify_ssh_host_key_fingerprint(public_key, attrs[:ssh_host_key_fingerprint]) do
          {:ok, Map.put(attrs, :ssh_host_public_key, normalized_public_key)}
        else
          {:error, message} -> {:error, pending_changeset_error(attrs, message)}
        end

      {:error, message} ->
        {:error, pending_changeset_error(attrs, message)}
    end
  end

  defp validate_ssh_host_public_key(attrs), do: {:ok, attrs}

  defp normalize_ssh_host_public_key(public_key_text) do
    trimmed_public_key = String.trim(public_key_text)

    cond do
      String.contains?(public_key_text, <<0>>) ->
        {:error, "must not contain NUL bytes"}

      byte_size(public_key_text) > @max_ssh_host_public_key_bytes ->
        {:error, "must be #{@max_ssh_host_public_key_bytes} bytes or less"}

      String.contains?(trimmed_public_key, ["\n", "\r"]) ->
        {:error, "must be a single OpenSSH public key line"}

      true ->
        decode_ssh_host_public_key(trimmed_public_key)
    end
  end

  defp decode_ssh_host_public_key(trimmed_public_key) do
    case :ssh_file.decode(trimmed_public_key, :public_key) do
      [{public_key, _attrs}] ->
        case ssh_host_key_algorithm(public_key) do
          nil ->
            {:error, "must be an RSA or ECDSA OpenSSH public key"}

          _algorithm ->
            {:ok, public_key, encode_ssh_host_public_key(public_key)}
        end

      _other ->
        {:error, "must contain exactly one OpenSSH public key"}
    end
  rescue
    _e -> {:error, "must be a valid OpenSSH public key"}
  end

  defp encode_ssh_host_public_key(public_key) do
    [{public_key, []}]
    |> :ssh_file.encode(:openssh_key)
    |> IO.iodata_to_binary()
    |> String.trim()
  end

  defp verify_ssh_host_key_algorithm(_public_key, nil), do: :ok

  defp verify_ssh_host_key_algorithm(public_key, algorithm) do
    if ssh_host_key_algorithm(public_key) == algorithm do
      :ok
    else
      {:error, "does not match ssh_host_key_algorithm"}
    end
  end

  defp verify_ssh_host_key_fingerprint(_public_key, nil), do: :ok

  defp verify_ssh_host_key_fingerprint(public_key, fingerprint) do
    if PKI.CSR.ssh_fingerprint(public_key) == fingerprint do
      :ok
    else
      {:error, "does not match ssh_host_key_fingerprint"}
    end
  end

  defp ssh_host_key_algorithm({:RSAPublicKey, _modulus, _exponent}), do: "rsa"

  defp ssh_host_key_algorithm({{:ECPoint, _point}, {:namedCurve, curve}})
       when curve in [
              {1, 2, 840, 10_045, 3, 1, 7},
              {1, 3, 132, 0, 34},
              {1, 3, 132, 0, 35}
            ],
       do: "ecdsa"

  defp ssh_host_key_algorithm({_point, {:namedCurve, curve}})
       when curve in [
              {1, 2, 840, 10_045, 3, 1, 7},
              {1, 3, 132, 0, 34},
              {1, 3, 132, 0, 35}
            ],
       do: "ecdsa"

  defp ssh_host_key_algorithm(_public_key), do: nil

  defp pending_changeset_error(attrs, message) do
    %AgentEnrollment{}
    |> AgentEnrollment.pending_changeset(attrs)
    |> Ecto.Changeset.add_error(:ssh_host_public_key, message)
  end

  defp atomize_keys(map) do
    Enum.reduce(map, %{}, fn
      {key, value}, acc when is_binary(key) and key in @allowed_request_keys ->
        Map.put(acc, String.to_existing_atom(key), value)

      {key, value}, acc when is_atom(key) ->
        Map.put(acc, key, value)

      _entry, acc ->
        acc
    end)
  end

  defp valid_dns?(value) when is_binary(value), do: String.contains?(value, ".")
  defp valid_dns?(_), do: false

  defp strip_sha256_prefix("SHA256:" <> fingerprint), do: fingerprint
  defp strip_sha256_prefix(fingerprint), do: fingerprint

  defp certificate_ttl_seconds do
    PKI.Issuer.agent_certificate_ttl_seconds()
  end

  defp seconds_from_now(seconds) do
    DateTime.utc_now()
    |> DateTime.add(seconds, :second)
    |> DateTime.truncate(:second)
  end

  defp now, do: DateTime.utc_now() |> DateTime.truncate(:second)

  defp ca_chain_pem do
    case PKI.CA.get_ca_chain() do
      {:ok, chain} -> chain
      {:error, _} -> nil
    end
  end

  defp ca_fingerprint(nil), do: nil
  defp ca_fingerprint(pem), do: :crypto.hash(:sha256, pem) |> Base.encode16(case: :lower)
end
