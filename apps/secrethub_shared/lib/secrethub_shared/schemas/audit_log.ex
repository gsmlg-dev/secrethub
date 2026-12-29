defmodule SecretHub.Shared.Schemas.AuditLog do
  @moduledoc """
  Schema for tamper-evident audit logging with hash chains.

  Every security-relevant event is logged with:
  - Complete actor information (agent, app, admin)
  - Secret access details
  - Authorization results
  - Source context (IP, hostname, K8s pod)
  - Hash chain fields for tamper detection

  The table is partitioned by timestamp for performance.
  """

  use Ecto.Schema
  alias SecretHub.Shared.AccessAudit.{Checkpoint, Event}
  alias SecretHub.Shared.HumanAuditEvidence
  alias SecretHub.Shared.Kubernetes.WorkloadRequest
  import Ecto.Changeset

  @primary_key {:id, :id, autogenerate: true}
  @foreign_key_type :binary_id
  @hash_versions [1, 2]
  @agent_lifecycle_events ~w(auth.agent_suspended auth.agent_revoked auth.agent_disconnect_requested auth.agent_deleted)
  @openvpn_events ~w(openvpn.authority.initialized openvpn.authority.imported
    openvpn.client.imported openvpn.client.issued openvpn.client.disabled
    openvpn.client.enabled openvpn.client.exported openvpn.server.refreshed)
  @acme_events ~w(acme.account.created acme.account.updated acme.account.registered
    acme.provider.created acme.provider.updated acme.provider.zones_discovered acme.certificate.configured
    acme.certificate.updated acme.issuance.requested acme.order.cancelled acme.order.failed
    acme.certificate.published acme.revocation.requested acme.revocation.confirmed
    acme.dns.intent acme.dns.prepared acme.dns.presented acme.dns.propagated acme.dns.cleanup acme.dns.cleaned)
  @external_events ~w(pki.external.root pki.external.export pki.external.import pki.external.cancel pki.external.activate pki.external.crl pki.external.halt pki.external.expire)
  @operator_events ~w(operator.bootstrap operator.status operator.invited operator.registered operator.cancelled operator.revoked operator.activated operator.push operator.push.bind operator.push.unbind operator.accepted operator.contribution operator.requests operator.access operator.roles operator.devices operator.certificates operator.audit operator.agent.approve operator.agent.reject operator.cli.approve operator.cli.reject operator.cli.revoke operator.ssh.approve operator.ssh.retire operator.device.revoke)
  @upgrade_event_types [
    "system.upgrade_gate_verified",
    "system.upgrade_stale_node_acknowledged"
  ]
  @upgrade_gate_evidence_keys [
    "acknowledgement_snapshot_hash",
    "capability",
    "gate",
    "report_hash"
  ]
  @client_auth_pki_event_types [
    "pki.client_auth.authority_initialized",
    "pki.client_auth.identity_created",
    "pki.client_auth.identity_disabled",
    "pki.client_auth.certificate_issued",
    "pki.client_auth.certificate_revoked",
    "pki.client_auth.crl_published",
    "pki.client_auth.agent_receipt_recorded",
    "pki.client_auth.agent_equivocation_detected"
  ]
  @client_auth_evidence_rules %{
    "pki.client_auth.authority_initialized" => %{
      evidence_keys: [
        "authority_id",
        "name",
        "ca_certificate_id",
        "ca_canonical_fingerprint",
        "key_algorithm",
        "initial_crl_id",
        "initial_crl_number"
      ],
      uuid_keys: ["authority_id", "ca_certificate_id", "initial_crl_id"],
      sha256_keys: ["ca_canonical_fingerprint"],
      integer_keys: ["initial_crl_number"],
      string_keys: ["name", "key_algorithm"]
    },
    "pki.client_auth.identity_created" => %{
      evidence_keys: ["identity_id", "name", "status"],
      uuid_keys: ["identity_id"],
      string_keys: ["name", "status"]
    },
    "pki.client_auth.identity_disabled" => %{
      evidence_keys: ["identity_id", "name", "revoked_certificates_count", "reason"],
      uuid_keys: ["identity_id"],
      string_keys: ["name", "reason"],
      integer_keys: ["revoked_certificates_count"]
    },
    "pki.client_auth.certificate_issued" => %{
      evidence_keys: [
        "identity_id",
        "identity_name",
        "certificate_id",
        "serial_number",
        "canonical_fingerprint",
        "valid_from",
        "valid_until",
        "request_id"
      ],
      uuid_keys: ["identity_id", "certificate_id", "request_id"],
      sha256_keys: ["canonical_fingerprint"],
      string_keys: ["identity_name", "serial_number", "valid_from", "valid_until"]
    },
    "pki.client_auth.certificate_revoked" => %{
      evidence_keys: [
        "certificate_id",
        "serial_number",
        "canonical_fingerprint",
        "client_auth_identity_id",
        "reason",
        "revoked_at"
      ],
      uuid_keys: ["certificate_id", "client_auth_identity_id"],
      sha256_keys: ["canonical_fingerprint"],
      string_keys: ["serial_number", "reason", "revoked_at"]
    },
    "pki.client_auth.crl_published" => %{
      evidence_keys: [
        "authority",
        "generation",
        "crl_number",
        "crl_der_sha256",
        "revoked_count",
        "next_update"
      ],
      sha256_keys: ["crl_der_sha256"],
      integer_keys: ["generation", "crl_number", "revoked_count"],
      string_keys: ["authority", "next_update"]
    },
    "pki.client_auth.agent_receipt_recorded" => %{
      evidence_keys: [
        "agent_id",
        "authority_id",
        "generation",
        "crl_number",
        "bundle_sha256",
        "status",
        "last_error_code",
        "last_error_detail",
        "applied_at",
        "last_applied_generation",
        "observation_sequence"
      ],
      optional_keys: [
        "last_error_code",
        "last_error_detail",
        "applied_at",
        "last_applied_generation",
        "observation_sequence"
      ],
      uuid_keys: ["authority_id"],
      sha256_keys: ["bundle_sha256"],
      integer_keys: [
        "generation",
        "crl_number",
        "last_applied_generation",
        "observation_sequence"
      ],
      string_keys: ["agent_id", "status", "last_error_code", "last_error_detail", "applied_at"]
    },
    "pki.client_auth.agent_equivocation_detected" => %{
      evidence_keys: [
        "agent_id",
        "authority_id",
        "generation",
        "reported_bundle_sha256",
        "reported_status",
        "observation_sequence"
      ],
      optional_keys: ["observation_sequence"],
      uuid_keys: ["authority_id"],
      sha256_keys: ["reported_bundle_sha256"],
      integer_keys: ["generation", "observation_sequence"],
      string_keys: ["agent_id", "reported_status"]
    }
  }
  @app_certificate_issuance_rules %{
    "auth.app_certificate_issuance_allowed" => %{
      evidence_keys: ["agent_id", "app_id", "certificate_id", "request_id", "result_code"],
      result_codes: ["issued", "replayed"],
      uuid_keys: ["agent_id", "app_id", "certificate_id", "request_id"]
    },
    "auth.app_certificate_issuance_denied" => %{
      evidence_keys: ["request_id", "result_code"],
      result_codes: [
        "idempotency_conflict",
        "invalid_agent_assignment",
        "invalid_csr",
        "invalid_request_id",
        "invalid_token",
        "unsupported_key"
      ],
      requestless_result_codes: ["invalid_request_id"],
      uuid_keys: ["request_id"]
    },
    "auth.app_certificate_issuance_failed" => %{
      evidence_keys: ["request_id", "result_code"],
      result_codes: ["ca_unavailable", "issuance_failed"],
      uuid_keys: ["request_id"]
    }
  }
  @app_certificate_issuance_evidence_error "must contain exactly the sanitized application certificate issuance evidence"
  @app_certificate_lifecycle_rules %{
    "auth.app_certificate_renewal_allowed" => %{
      evidence_root: "app_certificate_renewal",
      evidence_keys: [
        "app_id",
        "current_certificate_id",
        "issued_certificate_id",
        "request_id",
        "result_code"
      ],
      result_codes: ["renewed", "replayed"],
      uuid_keys: [
        "app_id",
        "current_certificate_id",
        "issued_certificate_id",
        "request_id"
      ]
    },
    "auth.app_certificate_renewal_denied" => %{
      evidence_root: "app_certificate_renewal",
      evidence_keys: ["request_id", "result_code"],
      result_codes: [
        "idempotency_conflict",
        "invalid_agent_assignment",
        "invalid_app_id",
        "invalid_csr",
        "invalid_current_certificate",
        "invalid_fingerprint",
        "invalid_proof",
        "invalid_request",
        "invalid_request_id",
        "unsupported_algorithm",
        "unsupported_key"
      ],
      requestless_result_codes: ["invalid_request", "invalid_request_id"],
      uuid_keys: ["request_id"]
    },
    "auth.app_certificate_renewal_failed" => %{
      evidence_root: "app_certificate_renewal",
      evidence_keys: ["request_id", "result_code"],
      result_codes: ["ca_unavailable", "renewal_failed"],
      uuid_keys: ["request_id"]
    },
    "auth.app_certificate_revoked" => %{
      evidence_root: "app_certificate_revocation",
      evidence_keys: ["app_id", "certificate_id", "reason", "result_code"],
      result_codes: ["revoked"],
      reason_codes: ["app_suspended", "compromised", "operator_revoked", "superseded"],
      uuid_keys: ["app_id", "certificate_id"]
    }
  }
  @app_certificate_lifecycle_evidence_error "must contain exactly the sanitized application certificate lifecycle evidence"
  @sha256_hex ~r/\A[0-9a-f]{64}\z/
  @control_characters ~r/[\x00-\x1F\x7F]/u

  schema "audit_logs" do
    # Event identification
    field(:event_id, :binary_id)
    field(:sequence_number, :integer)
    field(:timestamp, :utc_datetime)
    field(:event_type, :string)

    # Actor information
    field(:actor_type, :string)
    field(:actor_id, :string)
    field(:agent_id, :string)
    field(:app_id, :string)
    field(:admin_id, :string)

    # Certificate fingerprints for non-repudiation
    field(:agent_cert_fingerprint, :string)
    field(:app_cert_fingerprint, :string)

    # Secret information
    field(:secret_id, :string)
    field(:secret_version, :integer)
    field(:secret_type, :string)
    field(:lease_id, :binary_id)

    # Access control
    field(:access_granted, :boolean)
    field(:policy_matched, :string)
    field(:denial_reason, :string)

    # Source context
    field(:source_ip, EctoNetwork.INET)
    field(:hostname, :string)
    field(:kubernetes_namespace, :string)
    field(:kubernetes_pod, :string)

    # Full event data (flexible storage for event-specific fields)
    field(:event_data, :map)

    # Tamper-evidence fields (hash chain)
    field(:hash_version, :integer, default: 1)
    field(:previous_hash, :string)
    field(:current_hash, :string)
    field(:signature, :string)
    field(:signature_version, :integer, default: 1)
    field(:signing_key_id, :string)

    # Performance tracking
    field(:response_time_ms, :integer)
    field(:correlation_id, :binary_id)

    field(:created_at, :utc_datetime)
  end

  @doc """
  Changeset for creating an audit log entry.
  """
  def changeset(audit_log, attrs) do
    audit_log
    |> cast(attrs, [
      :event_id,
      :sequence_number,
      :timestamp,
      :event_type,
      :actor_type,
      :actor_id,
      :agent_id,
      :app_id,
      :admin_id,
      :agent_cert_fingerprint,
      :app_cert_fingerprint,
      :secret_id,
      :secret_version,
      :secret_type,
      :lease_id,
      :access_granted,
      :policy_matched,
      :denial_reason,
      :source_ip,
      :hostname,
      :kubernetes_namespace,
      :kubernetes_pod,
      :event_data,
      :hash_version,
      :previous_hash,
      :current_hash,
      :signature,
      :signature_version,
      :signing_key_id,
      :response_time_ms,
      :correlation_id,
      :created_at
    ])
    |> validate_required([:event_id, :sequence_number, :timestamp, :event_type, :hash_version])
    |> validate_inclusion(:event_type, valid_event_types())
    |> validate_inclusion(:hash_version, @hash_versions)
    |> validate_inclusion(:signature_version, [1, 2])
    |> validate_signature_key_id()
    |> validate_hash_version_event_type()
    |> validate_agent_lifecycle()
    |> validate_app_deletion()
    |> validate_runtime_policy_change()
    |> validate_operator_read()
    |> validate_access_audit_evidence()
    |> validate_access_retention_evidence()
    |> validate_kubernetes_binding_evidence()
    |> validate_human_evidence()
    |> validate_upgrade_gate_evidence()
    |> validate_client_auth_pki_evidence()
    |> validate_app_certificate_issuance_evidence()
    |> validate_app_certificate_lifecycle_evidence()
    |> unique_constraint(:event_id, name: :unique_event_id_timestamp)
    |> unique_constraint([:sequence_number, :timestamp], name: :unique_sequence_number_timestamp)
  end

  @doc """
  Valid event types for audit logging.
  """
  def valid_event_types do
    [
      # Secret access events
      "access.observed",
      "access.retention_checkpoint",
      "secret.accessed",
      "secret.dynamic_issued",
      "secret.lease_renewed",
      "secret.access_denied",
      # Secret mutation events
      "secret.created",
      "secret.updated",
      "secret.rotated",
      "secret.deleted",
      # Agent-scoped static secret writes (no values)
      "secret.agent_write",
      "secret.agent_delete",
      # Host credential runtime and management events (no values or lookup data)
      "host_credential.read",
      "host_credential.written",
      "host_credential.deleted",
      "host_credential.listed",
      "host_credential.reference_bound",
      "host_credential.reference_enabled",
      "host_credential.reference_rebound",
      "host_credential.reference_disabled",
      # Authentication events
      "auth.agent_bootstrap",
      "auth.agent_certificate_issued",
      "auth.agent_certificate_renewal_issued",
      "auth.agent_certificate_renewal_activated",
      "auth.agent_login",
      "auth.admin_login",
      "auth.app_certificate_issuance_allowed",
      "auth.app_certificate_issuance_denied",
      "auth.app_certificate_issuance_failed",
      "auth.app_certificate_renewal_allowed",
      "auth.app_certificate_renewal_denied",
      "auth.app_certificate_renewal_failed",
      "auth.app_certificate_revoked",
      "auth.failed",
      # AppRole authentication events
      "approle_created",
      "approle_deleted",
      "approle_login_failed",
      "approle_login_success",
      "approle_secret_rotated",
      "approle_token_issued",
      "approle_token_renewed",
      "approle_token_revoked",
      "approle.unauthorized_access",
      # Policy changes
      "policy.created",
      "policy.updated",
      "policy.deleted",
      "policy.bound",
      "policy.runtime_changed",
      "kubernetes.binding_changed",
      # SSH management and runtime views (no keys or signing payloads)
      "ssh.configuration",
      "ssh.identities",
      "ssh.authorize_sign",
      "ssh.authorized_keys",
      "ssh.known_hosts",
      "ssh.inventory",
      "ssh.identity_report",
      "ssh.identity_rotation_requested",
      "ssh.identity_rotation_overdue",
      "ssh.identity_keys_pruned",
      # System events
      "system.unsealed",
      "system.sealed",
      "system.backup_created",
      "system.certificate_revoked",
      "system.runtime_server_certificate_issued",
      "system.upgrade_gate_verified",
      "system.upgrade_stale_node_acknowledged",
      "acme.account.created",
      "acme.account.updated",
      "acme.account.registered",
      "acme.provider.created",
      "acme.provider.updated",
      "acme.provider.zones_discovered",
      "acme.certificate.configured",
      "acme.certificate.updated",
      "acme.issuance.requested",
      "acme.order.cancelled",
      "acme.order.failed",
      "acme.certificate.published",
      "acme.revocation.requested",
      "acme.revocation.confirmed",
      "acme.dns.presented",
      "acme.dns.intent",
      "acme.dns.prepared",
      "acme.dns.propagated",
      "acme.dns.cleanup",
      "acme.dns.cleaned",
      # Rate limiting events
      "rate_limit.exceeded",
      # Client Auth PKI events
      "pki.client_auth.authority_initialized",
      "pki.client_auth.identity_created",
      "pki.client_auth.identity_disabled",
      "pki.client_auth.certificate_issued",
      "pki.client_auth.certificate_revoked",
      "pki.client_auth.crl_published",
      "pki.client_auth.agent_receipt_recorded",
      "pki.client_auth.agent_equivocation_detected",
      # Vault lifecycle events
      "vault_started",
      "vault_initialized",
      "vault_unsealed",
      "vault_legacy_recovered",
      "vault_sealed",
      "vault_auto_sealed"
    ] ++
      @agent_lifecycle_events ++
      ["auth.app_deleted"] ++
      @openvpn_events ++ @external_events ++ @operator_events ++ HumanAuditEvidence.events()
  end

  @client_auth_evidence_error "must contain exactly the sanitized client auth PKI evidence"

  defp validate_signature_key_id(changeset) do
    case get_field(changeset, :signature_version) do
      2 ->
        changeset
        |> validate_required([:signing_key_id])
        |> validate_format(:signing_key_id, ~r/\A[a-zA-Z0-9_.-]{1,64}\z/)

      _ ->
        changeset
    end
  end

  defp validate_hash_version_event_type(changeset) do
    event_type = get_field(changeset, :event_type)
    hash_version = get_field(changeset, :hash_version)

    v2_supported_event_types =
      @upgrade_event_types ++
        @agent_lifecycle_events ++
        ["auth.app_deleted"] ++
        @external_events ++
        @operator_events ++
        @openvpn_events ++
        @acme_events ++
        @client_auth_pki_event_types ++
        [
          "access.observed",
          "access.retention_checkpoint",
          "kubernetes.binding_changed",
          "policy.runtime_changed"
        ] ++
        HumanAuditEvidence.events()

    cond do
      event_type in v2_supported_event_types and hash_version != 2 ->
        add_error(changeset, :hash_version, "must use hash version 2")

      hash_version == 2 and event_type not in v2_supported_event_types ->
        add_error(changeset, :hash_version, "is only supported for upgrade gate events")

      true ->
        changeset
    end
  end

  defp validate_agent_lifecycle(changeset) do
    if get_field(changeset, :event_type) in @agent_lifecycle_events do
      agent_id = get_field(changeset, :agent_id)

      with %{"agent_id" => ^agent_id, "certificate_id" => certificate_id} = data
           when map_size(data) == 2 and is_binary(agent_id) <- get_field(changeset, :event_data),
           true <- is_nil(certificate_id) or match?({:ok, _}, Ecto.UUID.cast(certificate_id)) do
        changeset
      else
        _ -> add_error(changeset, :event_data, "expected only the Agent and certificate IDs")
      end
    else
      changeset
    end
  end

  defp validate_app_deletion(changeset) do
    if get_field(changeset, :event_type) == "auth.app_deleted" do
      app_id = get_field(changeset, :app_id)

      if match?({:ok, _}, Ecto.UUID.cast(app_id)) and
           get_field(changeset, :event_data) == %{"app_id" => app_id},
         do: changeset,
         else: add_error(changeset, :event_data, "expected only the application ID")
    else
      changeset
    end
  end

  defp validate_runtime_policy_change(changeset) do
    if get_field(changeset, :event_type) == "policy.runtime_changed" do
      case get_field(changeset, :event_data) do
        %{
          "action" => action,
          "policy_id" => id,
          "scope" => scope,
          "revision" => rev,
          "deny_policy" => deny,
          "entity_bindings_count" => count
        } = data
        when map_size(data) == 6 and action in ~w(created updated deleted) and
               scope in ~w(bound detached global) and is_boolean(deny) and is_integer(count) and
               count >= 0 and is_integer(rev) and rev >= 0 ->
          validate_runtime_scope(changeset, id, scope, count)

        _ ->
          add_error(changeset, :event_data, "invalid runtime policy evidence")
      end
    else
      changeset
    end
  end

  defp validate_runtime_scope(changeset, id, scope, count) do
    expected_count = if scope == "bound", do: count > 0, else: count == 0

    if expected_count and match?({:ok, _}, Ecto.UUID.cast(id)),
      do: changeset,
      else: add_error(changeset, :event_data, "invalid policy ID or scope")
  end

  defp validate_operator_read(changeset) do
    if get_field(changeset, :event_type) in @operator_events do
      trace_id = get_field(changeset, :correlation_id)

      case get_field(changeset, :event_data) do
        %{"request_trace_id" => ^trace_id} = data
        when map_size(data) == 1 and is_binary(trace_id) ->
          changeset

        _ ->
          add_error(changeset, :event_data, "expected only the request trace ID")
      end
    else
      changeset
    end
  end

  defp validate_kubernetes_binding_evidence(changeset) do
    if get_field(changeset, :event_type) == "kubernetes.binding_changed" do
      validate_kubernetes_binding_data(changeset, get_field(changeset, :event_data))
    else
      changeset
    end
  end

  defp validate_kubernetes_binding_data(
         changeset,
         %{
           "action" => action,
           "kind" => kind,
           "id" => id,
           "revision" => revision,
           "enabled" => enabled
         } =
           evidence
       )
       when map_size(evidence) == 5 and action in ~w(created updated policy_created) and
              kind in ~w(clusters nodes workloads) and is_integer(revision) and revision > 0 and
              is_boolean(enabled) do
    if WorkloadRequest.uuid?(id), do: changeset, else: invalid_binding_evidence(changeset)
  end

  defp validate_kubernetes_binding_data(changeset, _), do: invalid_binding_evidence(changeset)

  defp invalid_binding_evidence(changeset),
    do:
      add_error(
        changeset,
        :event_data,
        "must contain exactly validated Kubernetes binding evidence"
      )

  defp validate_access_audit_evidence(changeset) do
    if get_field(changeset, :event_type) == "access.observed" do
      validate_access_audit_data(changeset, get_field(changeset, :event_data))
    else
      changeset
    end
  end

  defp validate_access_audit_data(
         changeset,
         %{
           "access_audit" =>
             %{"namespace" => namespace, "received_at" => received, "envelope" => envelope} =
               evidence
         } = data
       )
       when map_size(data) == 1 and map_size(evidence) == 3 and is_binary(namespace) and
              is_binary(received) do
    with {:ok, normalized} <- Event.validate(envelope),
         true <- normalized == envelope,
         true <- namespace == access_namespace(envelope),
         {:ok, _, _} <- DateTime.from_iso8601(received) do
      changeset
    else
      _ -> invalid_access_audit_data(changeset)
    end
  end

  defp validate_access_audit_data(changeset, _data), do: invalid_access_audit_data(changeset)

  defp invalid_access_audit_data(changeset),
    do: add_error(changeset, :event_data, "must contain exactly validated access audit evidence")

  defp access_namespace(%{"agent_id" => agent}) when is_binary(agent), do: "agent:" <> agent
  defp access_namespace(_envelope), do: "core"

  defp validate_access_retention_evidence(changeset) do
    if get_field(changeset, :event_type) == "access.retention_checkpoint" do
      case Checkpoint.validate_marker(get_field(changeset, :event_data)) do
        {:ok, _} ->
          changeset

        {:error, _} ->
          add_error(
            changeset,
            :event_data,
            "must contain exactly validated retention checkpoint evidence"
          )
      end
    else
      changeset
    end
  end

  defp validate_human_evidence(changeset) do
    event = get_field(changeset, :event_type)

    if event in HumanAuditEvidence.events() do
      case HumanAuditEvidence.validate(event, get_field(changeset, :event_data)) do
        {:ok, data} -> put_change(changeset, :event_data, data)
        {:error, _} -> add_error(changeset, :event_data, "must contain sanitized Human evidence")
      end
    else
      changeset
    end
  end

  defp validate_client_auth_pki_evidence(changeset) do
    event_type = get_field(changeset, :event_type)

    case Map.get(@client_auth_evidence_rules, event_type) do
      nil ->
        changeset

      rule ->
        case normalize_client_auth_pki_evidence(get_field(changeset, :event_data), rule) do
          {:ok, event_data} ->
            put_change(changeset, :event_data, event_data)

          :error ->
            add_error(changeset, :event_data, @client_auth_evidence_error)
        end
    end
  end

  defp normalize_client_auth_pki_evidence(event_data, rule) when is_map(event_data) do
    with {:ok, pairs} <- normalize_pairs(event_data),
         raw_map = Map.new(pairs),
         required_keys = rule.evidence_keys -- Map.get(rule, :optional_keys, []),
         true <- Enum.all?(required_keys, &Map.has_key?(raw_map, &1)),
         true <- Enum.all?(Map.keys(raw_map), &(&1 in rule.evidence_keys)),
         {:ok, norm_uuids} <-
           normalize_uuid_evidence(
             raw_map,
             Enum.filter(Map.get(rule, :uuid_keys, []), &Map.has_key?(raw_map, &1))
           ),
         true <-
           Enum.all?(Map.get(rule, :sha256_keys, []), fn k ->
             case norm_uuids[k] do
               nil -> k in Map.get(rule, :optional_keys, [])
               val when is_binary(val) -> Regex.match?(@sha256_hex, val)
               _ -> false
             end
           end),
         true <-
           Enum.all?(Map.get(rule, :integer_keys, []), fn k ->
             case norm_uuids[k] do
               nil -> k in Map.get(rule, :optional_keys, [])
               val when is_integer(val) -> val >= 0
               _ -> false
             end
           end),
         true <-
           Enum.all?(Map.get(rule, :string_keys, []), fn k ->
             case norm_uuids[k] do
               nil -> k in Map.get(rule, :optional_keys, [])
               val when is_binary(val) -> not Regex.match?(@control_characters, val)
               _ -> false
             end
           end) do
      {:ok, norm_uuids}
    else
      _ -> :error
    end
  end

  defp normalize_client_auth_pki_evidence(_event_data, _rule), do: :error

  defp validate_upgrade_gate_evidence(changeset) do
    if get_field(changeset, :event_type) in @upgrade_event_types do
      case normalize_upgrade_gate_evidence(get_field(changeset, :event_data)) do
        {:ok, event_data} ->
          put_change(changeset, :event_data, event_data)

        {:error, reason} ->
          add_error(changeset, :event_data, reason)
      end
    else
      changeset
    end
  end

  defp validate_app_certificate_issuance_evidence(changeset) do
    event_type = get_field(changeset, :event_type)

    case Map.fetch(@app_certificate_issuance_rules, event_type) do
      {:ok, rule} ->
        case normalize_app_certificate_issuance_evidence(
               get_field(changeset, :event_data),
               rule
             ) do
          {:ok, event_data} ->
            put_change(changeset, :event_data, event_data)

          :error ->
            add_error(
              changeset,
              :event_data,
              @app_certificate_issuance_evidence_error
            )
        end

      :error ->
        changeset
    end
  end

  defp validate_app_certificate_lifecycle_evidence(changeset) do
    event_type = get_field(changeset, :event_type)

    case Map.fetch(@app_certificate_lifecycle_rules, event_type) do
      {:ok, rule} ->
        case normalize_app_certificate_lifecycle_evidence(
               get_field(changeset, :event_data),
               rule
             ) do
          {:ok, event_data} ->
            put_change(changeset, :event_data, event_data)

          :error ->
            add_error(
              changeset,
              :event_data,
              @app_certificate_lifecycle_evidence_error
            )
        end

      :error ->
        changeset
    end
  end

  defp normalize_app_certificate_lifecycle_evidence(event_data, rule) do
    evidence_root = rule.evidence_root

    with {:ok, %{^evidence_root => evidence}} <-
           normalize_exact_map(event_data, [evidence_root]),
         {:ok, evidence_pairs} <- normalize_pairs(evidence),
         evidence = Map.new(evidence_pairs),
         evidence_keys <- lifecycle_evidence_keys(rule, evidence),
         {:ok, normalized_evidence} <- normalize_exact_map(evidence, evidence_keys),
         true <- normalized_evidence["result_code"] in rule.result_codes,
         true <- valid_lifecycle_reason?(normalized_evidence, rule),
         {:ok, normalized_evidence} <-
           normalize_uuid_evidence(
             normalized_evidence,
             Enum.filter(rule.uuid_keys, &Map.has_key?(normalized_evidence, &1))
           ) do
      {:ok, %{evidence_root => normalized_evidence}}
    else
      _other -> :error
    end
  end

  defp lifecycle_evidence_keys(rule, evidence) do
    if evidence["result_code"] in Map.get(rule, :requestless_result_codes, []),
      do: ["result_code"],
      else: rule.evidence_keys
  end

  defp valid_lifecycle_reason?(evidence, rule) do
    case Map.fetch(rule, :reason_codes) do
      {:ok, reasons} -> evidence["reason"] in reasons
      :error -> not Map.has_key?(evidence, "reason")
    end
  end

  defp normalize_app_certificate_issuance_evidence(event_data, rule) do
    with {:ok, %{"app_certificate_issuance" => issuance}} <-
           normalize_exact_map(event_data, ["app_certificate_issuance"]),
         {:ok, issuance_pairs} <- normalize_pairs(issuance),
         issuance = Map.new(issuance_pairs),
         evidence_keys <- app_certificate_issuance_evidence_keys(rule, issuance),
         {:ok, normalized_issuance} <-
           normalize_exact_map(issuance, evidence_keys),
         true <- normalized_issuance["result_code"] in rule.result_codes,
         {:ok, normalized_issuance} <-
           normalize_uuid_evidence(
             normalized_issuance,
             Enum.filter(rule.uuid_keys, &Map.has_key?(normalized_issuance, &1))
           ) do
      {:ok, %{"app_certificate_issuance" => normalized_issuance}}
    else
      _other -> :error
    end
  end

  defp app_certificate_issuance_evidence_keys(rule, issuance) do
    if issuance["result_code"] in Map.get(rule, :requestless_result_codes, []),
      do: ["result_code"],
      else: rule.evidence_keys
  end

  defp normalize_uuid_evidence(evidence, uuid_keys) do
    Enum.reduce_while(uuid_keys, {:ok, evidence}, fn key, {:ok, normalized} ->
      case Ecto.UUID.cast(normalized[key]) do
        {:ok, uuid} -> {:cont, {:ok, Map.put(normalized, key, uuid)}}
        :error -> {:halt, :error}
      end
    end)
  end

  defp normalize_upgrade_gate_evidence(event_data) do
    with {:ok, %{"upgrade_gate" => upgrade_gate}} <-
           normalize_exact_map(event_data, ["upgrade_gate"]),
         {:ok, normalized_gate} <-
           normalize_exact_map(upgrade_gate, @upgrade_gate_evidence_keys),
         :ok <- validate_public_string(normalized_gate["gate"], "gate"),
         :ok <- validate_public_string(normalized_gate["capability"], "capability"),
         :ok <- validate_sha256(normalized_gate["report_hash"], "report_hash"),
         :ok <-
           validate_sha256(
             normalized_gate["acknowledgement_snapshot_hash"],
             "acknowledgement_snapshot_hash"
           ) do
      {:ok, %{"upgrade_gate" => normalized_gate}}
    end
  end

  defp normalize_exact_map(value, expected_keys) when is_map(value) do
    with {:ok, pairs} <- normalize_pairs(value),
         true <- Enum.sort(Enum.map(pairs, &elem(&1, 0))) == Enum.sort(expected_keys) do
      {:ok, Map.new(pairs)}
    else
      false -> {:error, "must contain exactly the sanitized upgrade gate evidence"}
      {:error, _reason} = error -> error
    end
  end

  defp normalize_exact_map(_value, _expected_keys) do
    {:error, "must contain exactly the sanitized upgrade gate evidence"}
  end

  defp normalize_pairs(value) when is_map(value) do
    pairs =
      Enum.map(value, fn {key, nested_value} ->
        {normalize_key(key), nested_value}
      end)

    cond do
      Enum.any?(pairs, fn {key, _value} -> key == :error end) ->
        {:error, "must use string or atom evidence keys"}

      pairs |> Enum.map(&elem(&1, 0)) |> Enum.uniq() |> length() != length(pairs) ->
        {:error, "must not contain keys duplicated after string normalization"}

      true ->
        {:ok, pairs}
    end
  end

  defp normalize_pairs(_value), do: {:error, "must be a map"}

  defp normalize_key(key) when is_binary(key), do: key
  defp normalize_key(key) when is_atom(key), do: Atom.to_string(key)
  defp normalize_key(_key), do: :error

  defp validate_public_string(value, field_name)
       when is_binary(value) and byte_size(value) > 0 do
    if String.valid?(value) and String.trim(value) != "" and
         not Regex.match?(@control_characters, value) do
      :ok
    else
      {:error, "#{field_name} must be a non-empty public string"}
    end
  end

  defp validate_public_string(_value, field_name) do
    {:error, "#{field_name} must be a non-empty public string"}
  end

  defp validate_sha256(value, _field_name)
       when is_binary(value) and byte_size(value) == 64 do
    if Regex.match?(@sha256_hex, value) do
      :ok
    else
      {:error, "upgrade gate hashes must be lowercase SHA-256 hex"}
    end
  end

  defp validate_sha256(_value, field_name) do
    {:error, "#{field_name} must be lowercase 64-character SHA-256 hex"}
  end
end
