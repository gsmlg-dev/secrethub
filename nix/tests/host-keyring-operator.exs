defmodule SecretHub.Test.HostKeyringOperator do
  @moduledoc """
  VM-local operator commands, loaded inside the running, unsealed Core release.

  `run/1` accepts a JSON object and returns a JSON-safe object with `ok` and,
  on failure, a bounded `reason`. It starts no listener and changes no transport
  authentication. The VM driver owns the private command dispatcher.

  Commands:
    * approve: fingerprint (SHA256 token or ssh-keygen output), hostname
    * connected: agent_id, fingerprint
    * seed / grant / revoke_policy / revoke_agent: agent_id
    * rotate / disable_reference / enable_reference: agent_id, entry_id
    * evidence: agent_id; optional since (ISO8601), request_id

  Seed returns `policy_id` and `systemd`, including the dynamically allocated
  `entry_id`, selectors, source identifiers, version, SHA-256 and byte size.
  Rotation returns the same descriptor with a new digest and version. Values
  are generated in Core and never returned. Consumer tests create their own
  Git, Docker and Python entries through the installed clients.
  """

  alias SecretHub.Core.{Agents, Audit, Policies, Secrets, UpgradeGates}
  alias SecretHub.Core.AccessAudit.Queries
  alias SecretHub.Core.Agents.{ConnectionManager, Enrollment}
  alias SecretHub.Core.HostCredentials.Management
  alias SecretHub.Core.PKI.{CertificateIdentity, CSR}
  alias SecretHub.Shared.HostCredentials, as: Contract

  @actor "operator:nixos-vm"
  @service "nixos-systemd-host-keyring"
  @account "service"

  def run(request) when is_map(request) do
    request |> dispatch() |> Map.put("ok", true)
  rescue
    exception ->
      # Keep argument values, exception messages and request bodies private.
      frames =
        for {module, function, _, location} <- Enum.take(__STACKTRACE__, 5),
            do: "#{inspect(module)}.#{function}:#{location[:line]}"

      %{
        "ok" => false,
        "reason" => "operator_exception",
        "type" => inspect(exception.__struct__),
        "frames" => frames
      }
  catch
    {:operator_error, reason} -> %{"ok" => false, "reason" => reason}
    :exit, _ -> %{"ok" => false, "reason" => "dependency_unavailable"}
  end

  def run(_), do: %{"ok" => false, "reason" => "invalid_request"}

  defp dispatch(%{"action" => "approve"} = request) do
    fingerprint = expected_fingerprint(request)
    hostname = required(request, "hostname")

    enrollment =
      case Enum.filter(Enrollment.list_pending(), fn pending ->
             pending.ssh_host_key_fingerprint == fingerprint and pending.hostname == hostname
           end) do
        [pending] ->
          check(
            CSR.ssh_fingerprint(ssh_key(pending.ssh_host_public_key)) == fingerprint,
            "host_key_mismatch"
          )

          ok(Enrollment.approve(pending.id, @actor), "approval_failed")

        [] ->
          # A repeated dispatcher request may arrive after successful approval.
          agent =
            Enum.find(
              Agents.list_agents(),
              &(&1.ssh_host_key_fingerprint == fingerprint and
                  &1.hostname == hostname)
            ) || fail("pending")

          Enrollment.get_enrollment(agent.metadata["current_enrollment_id"]) || fail("pending")

        _ ->
          fail("ambiguous_pending")
      end

    agent = Agents.get_agent(enrollment.agent_id) || fail("pending")
    check(agent.ssh_host_key_fingerprint == fingerprint, "host_key_mismatch")

    %{
      "agent_id" => agent.agent_id,
      "agent_uuid" => agent.id,
      "enrollment_id" => enrollment.id,
      "fingerprint" => fingerprint
    }
  end

  defp dispatch(%{"action" => "connected"} = request) do
    agent = agent(request)
    expected = expected_fingerprint(request)
    connection = ok(ConnectionManager.get_connection(agent.agent_id), "not_connected")
    certificate = agent.certificate || fail("not_connected")
    enrollment = Enrollment.get_enrollment(certificate.enrollment_id) || fail("not_finalized")
    check(enrollment.status == :finalized, "not_finalized")
    check(Agents.authorize_runtime(agent.agent_id, certificate.id) == :ok, "not_connected")

    host_key = ssh_key(enrollment.ssh_host_public_key)
    csr = ok(CSR.parse(enrollment.csr_pem), "invalid_enrollment_csr")
    leaf = X509.Certificate.from_pem!(certificate.certificate_pem)
    tls_key = X509.Certificate.public_key(leaf)
    metadata = connection.metadata

    check(
      CSR.ssh_fingerprint(host_key) == expected and
        agent.ssh_host_key_fingerprint == expected and
        enrollment.ssh_host_key_fingerprint == expected and
        certificate.ssh_host_key_fingerprint == expected,
      "host_key_mismatch"
    )

    check(X509.CSR.public_key(csr) == tls_key and tls_key != host_key, "tls_key_mismatch")

    check(
      certificate.entity_id == agent.agent_id and certificate.entity_type == "agent" and
        certificate.cert_type == :agent_client and enrollment.agent_id == agent.agent_id and
        metadata[:certificate_id] == certificate.id and
        metadata[:certificate_serial] == certificate.serial_number and
        metadata[:certificate_fingerprint] == certificate.fingerprint and
        connection.cert_serial == certificate.serial_number and
        Process.alive?(connection.socket_pid),
      "connection_certificate_mismatch"
    )

    %{
      "agent_id" => agent.agent_id,
      "agent_uuid" => agent.id,
      "enrollment_id" => enrollment.id,
      "enrollment_status" => "finalized",
      "fingerprint" => expected,
      "certificate_id" => certificate.id,
      "certificate_sha256" =>
        ok(
          CertificateIdentity.canonical_fingerprint_from_pem(certificate.certificate_pem),
          "invalid_certificate"
        ),
      "host_identity_bound" => true,
      "tls_key_distinct" => true,
      "csr_matches_certificate" => true,
      "mtls_connected" => true
    }
  end

  defp dispatch(%{"action" => "seed"} = request) do
    agent = agent(request)
    policy = grant(agent)

    source =
      case Secrets.get_secret_by_path(source_path(agent)) do
        {:ok, source} ->
          source

        {:error, _} ->
          ok(
            Secrets.create_secret(%{
              name: "NixOS host keyring systemd",
              secret_path: source_path(agent),
              value_format: "structured",
              secret_data: material(),
              metadata: %{"fixture" => "nixos-host-keyring"}
            }),
            "seed_failed"
          )
      end

    binding =
      bindings(agent)
      |> Enum.find(
        &(&1["namespace"] == "generic" and &1["service"] == @service and
            &1["account"] == @account)
      )

    binding =
      binding ||
        Management.bind_reference(
          agent.id,
          %{
            "namespace" => "generic",
            "service" => @service,
            "account" => @account,
            "secret_id" => source.id,
            "value_field" => "password",
            "username_field" => "username"
          },
          @actor
        )
        |> ok("binding_failed")
        |> Management.describe()

    check(
      binding["source_kind"] == "reference" and binding["source_secret_id"] == source.id,
      "fixture_conflict"
    )

    %{"agent_id" => agent.agent_id, "policy_id" => policy.id, "systemd" => descriptor(binding)}
  end

  defp dispatch(%{"action" => "grant"} = request) do
    agent = agent(request)
    policy = grant(agent)
    %{"agent_id" => agent.agent_id, "policy_id" => policy.id, "granted" => true}
  end

  defp dispatch(%{"action" => "revoke_policy"} = request) do
    agent = agent(request)
    policy = ok(Policies.get_policy_by_name(policy_name(agent)), "policy_not_found")

    updated =
      ok(Policies.unbind_policy_from_entity(policy.id, "agent:" <> agent.id), "revoke_failed")

    check(updated.bindings_detached and updated.entity_bindings == [], "revoke_not_persisted")
    %{"agent_id" => agent.agent_id, "policy_id" => policy.id, "granted" => false}
  end

  defp dispatch(%{"action" => "rotate"} = request) do
    agent = agent(request)
    binding = fixture_binding(agent, required(request, "entry_id"))

    ok(
      Secrets.update_secret(binding["source_secret_id"], %{"secret_data" => material()},
        created_by: @actor,
        change_description: "NixOS qualification rotation"
      ),
      "rotation_failed"
    )

    %{"agent_id" => agent.agent_id, "systemd" => descriptor(binding)}
  end

  defp dispatch(%{"action" => action} = request)
       when action in ["disable_reference", "enable_reference"] do
    agent = agent(request)
    binding = fixture_binding(agent, required(request, "entry_id"))

    result =
      if action == "disable_reference",
        do: Management.disable_reference(binding["entry_id"], @actor),
        else: Management.enable_reference(binding["entry_id"], @actor)

    saved = result |> ok("binding_update_failed") |> Management.describe()
    %{"agent_id" => agent.agent_id, "systemd" => descriptor(saved)}
  end

  defp dispatch(%{"action" => "revoke_agent"} = request) do
    agent = agent(request)
    ok(Agents.revoke_agent(agent.agent_id, "NixOS qualification revocation"), "revoke_failed")
    saved = Agents.get_agent(agent.agent_id)
    check(saved.status == :revoked and saved.certificate.revoked, "revocation_not_persisted")
    expected = %{"agent_id" => saved.agent_id, "certificate_id" => saved.certificate_id}

    check(
      Enum.any?(Audit.search_logs(%{event_type: "auth.agent_revoked"}), fn log ->
        log.agent_id == saved.agent_id and log.event_data == expected and
          log.hash_version == 2 and log.signature_version == 2
      end),
      "revocation_not_audited"
    )

    check(Audit.verify_chain() == {:ok, :valid}, "invalid_revocation_chain")

    %{
      "agent_id" => agent.agent_id,
      "revoked" => true,
      "revocation_audited" => true,
      "certificate_id" => saved.certificate_id,
      "certificate_revoked" => true
    }
  end

  defp dispatch(%{"action" => "evidence"} = request) do
    agent = agent(request)

    filters = %{
      "agent_id" => agent.agent_id,
      "limit" => 100,
      "from" => request["since"] || DateTime.add(DateTime.utc_now(), -3600)
    }

    requests =
      all_requests(filters, [], 0)
      |> Enum.filter(
        &(String.starts_with?(&1.operation || "", "credential_") and
            (is_nil(request["request_id"]) or &1.request_id == request["request_id"]))
      )

    timelines =
      Enum.map(requests, fn row ->
        events = ok(Queries.timeline(row.namespace, row.request_id), "audit_unavailable")
        {row, events}
      end)

    events = Enum.flat_map(timelines, &elem(&1, 1))
    proofs = Enum.map(timelines, &request_proof/1)
    values = fixture_values(agent)
    audit_logs = Audit.search_logs(%{limit: 10_000})
    check(length(audit_logs) < 10_000, "audit_scan_limit")
    scanned = Enum.map(events, & &1.envelope) ++ Enum.map(audit_logs, & &1.event_data)

    %{
      "agent_id" => agent.agent_id,
      "summary" => ok(Queries.summary(Map.delete(filters, "limit")), "audit_unavailable"),
      "requests" => proofs,
      "joined_success_operations" =>
        proofs |> Enum.filter(& &1["joined_success"]) |> Enum.frequencies_by(& &1["operation"]),
      "joined_denied_count" => Enum.count(proofs, & &1["joined_denied"]),
      "chain_valid" => Audit.verify_chain() == {:ok, :valid},
      "all_core_events_chained" => events != [] and Enum.all?(events, &chained?/1),
      "canary_versions_checked" => length(values),
      "contains_secret_material" => Enum.any?(scanned, &contains_value?(&1, values))
    }
  end

  defp dispatch(_), do: fail("invalid_action")

  defp grant(agent) do
    patterns =
      for namespace <- Contract.namespaces(),
          suffix <- ["", ".*"],
          do: Contract.collection_resource(agent.id, namespace) <> suffix

    attrs = %{
      name: policy_name(agent),
      entity_bindings: ["agent:" <> agent.id],
      created_by: @actor,
      policy_document: %{
        "version" => "1.0",
        "allowed_secrets" => patterns ++ [source_path(agent)],
        "allowed_operations" => Contract.operations() ++ ["read"]
      }
    }

    policy =
      case Policies.get_policy_by_name(policy_name(agent)) do
        {:ok, policy} ->
          ok(
            Policies.bind_policy_to_entity(policy.id, "agent:" <> agent.id),
            "grant_failed"
          )

        {:error, _} ->
          ok(Policies.create_policy(attrs), "grant_failed")
      end

    ok(UpgradeGates.verify_typed_runtime_authorization(actor_id: @actor), "typed_gate_failed")
    policy
  end

  defp descriptor(binding) do
    source = ok(Secrets.get_secret(binding["source_secret_id"]), "source_not_found")

    value =
      ok(Secrets.read_exact_material(source.id, source.version), "source_unavailable")
      |> Map.fetch!("password")

    Map.take(
      binding,
      ~w(entry_id namespace service authority account context source_secret_id state revision)
    )
    |> Map.merge(%{
      "source_path" => source.secret_path,
      "username" => @account,
      "version" => source.version,
      "sha256" => digest(value),
      "byte_size" => byte_size(value)
    })
  end

  defp fixture_binding(agent, entry_id) do
    binding =
      Enum.find(bindings(agent), &(&1["entry_id"] == entry_id)) || fail("binding_not_found")

    source = ok(Secrets.get_secret(binding["source_secret_id"]), "source_not_found")

    check(
      binding["source_kind"] == "reference" and binding["service"] == @service and
        source.secret_path == source_path(agent),
      "not_fixture_binding"
    )

    binding
  end

  defp fixture_values(agent) do
    case Secrets.get_secret_by_path(source_path(agent)) do
      {:ok, source} ->
        versions = [
          source.version | Enum.map(Secrets.list_secret_versions(source.id), & &1.version_number)
        ]

        Enum.map(Enum.uniq(versions), fn version ->
          data = ok(Secrets.read_exact_material(source.id, version), "source_unavailable")
          Map.fetch!(data, "password")
        end)

      {:error, _} ->
        []
    end
  end

  defp request_proof({row, observations}) do
    events = Enum.map(observations, & &1.envelope)

    %{
      "request_id" => row.request_id,
      "namespace" => row.namespace,
      "operation" => row.operation,
      "outcome" => row.outcome,
      "core_outcome" => row.core_outcome,
      "reason_code" => row.reason_code,
      "secret_path" => row.secret_path,
      "cache_status" => row.cache_status,
      "incomplete" => row.incomplete,
      "contradictory" => row.contradictory,
      "joined_success" => joined?(events, "core_access", "success"),
      "joined_denied" => joined?(events, "core_decision", "denied"),
      "phases" =>
        Enum.map(events, &Map.take(&1, ~w(source phase outcome reason_code attempt_id))),
      "audit_log_ids" => Enum.map(observations, & &1.audit_log_id)
    }
  end

  defp joined?(events, core_phase, outcome) do
    attempts =
      events
      |> Enum.filter(
        &(&1["source"] == "core" and
            &1["phase"] == core_phase and &1["outcome"] == outcome)
      )
      |> Enum.map(& &1["attempt_id"])

    Enum.any?(
      events,
      &(&1["source"] == "agent" and &1["phase"] == "response_sent" and
          &1["outcome"] == outcome and is_binary(&1["attempt_id"]) and
          &1["attempt_id"] in attempts)
    )
  end

  defp chained?(observation) do
    case Audit.get_log(observation.audit_log_id) do
      {:ok, log} ->
        evidence = log.event_data["access_audit"] || %{}

        log.event_type == "access.observed" and log.hash_version == 2 and
          log.timestamp == observation.audit_log_timestamp and
          evidence["namespace"] == observation.namespace and
          evidence["envelope"] == observation.envelope

      _ ->
        false
    end
  end

  defp all_requests(_filters, _acc, pages) when pages >= 20, do: fail("audit_page_limit")

  defp all_requests(filters, acc, pages) do
    page = ok(Queries.requests(filters), "audit_unavailable")
    entries = acc ++ page.entries

    if page.next_cursor,
      do: all_requests(Map.put(filters, "cursor", page.next_cursor), entries, pages + 1),
      else: entries
  end

  defp contains_value?(data, values) do
    encoded = Jason.encode!(data)

    Enum.any?(values, fn value ->
      Enum.any?([value, digest(value), Base.encode64(value)], fn candidate ->
        escaped = candidate |> Jason.encode!() |> String.slice(1..-2//1)
        String.contains?(encoded, escaped)
      end)
    end)
  end

  defp material,
    do: %{
      "username" => @account,
      "password" =>
        "nixos-host-keyring-" <>
          Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false) <> "\n"
    }

  defp digest(value), do: :crypto.hash(:sha256, value) |> Base.encode16(case: :lower)
  defp source_path(agent), do: "qualification.host-keyring.#{agent.id}.systemd"
  defp policy_name(agent), do: "nixos-host-keyring-#{agent.id}"
  defp bindings(agent), do: ok(Management.list_bindings(agent.id), "bindings_unavailable")

  defp agent(request),
    do: Agents.get_agent(required(request, "agent_id")) || fail("agent_not_found")

  defp expected_fingerprint(request) do
    required(request, "fingerprint")
    |> String.split()
    |> Enum.find(&Regex.match?(~r/\ASHA256:[A-Za-z0-9+\/]{43}\z/, &1))
    |> case do
      nil -> fail("invalid_fingerprint")
      fingerprint -> fingerprint
    end
  end

  defp ssh_key(text) do
    case :ssh_file.decode(text, :public_key) do
      [{key, _}] -> key
      _ -> fail("invalid_host_key")
    end
  end

  defp required(request, key) do
    case request[key] do
      value when is_binary(value) and byte_size(value) > 0 -> value
      _ -> fail("invalid_request")
    end
  end

  defp ok({:ok, value}, _reason), do: value
  defp ok(_, reason), do: fail(reason)
  defp check(true, _reason), do: :ok
  defp check(_, reason), do: fail(reason)
  defp fail(reason), do: throw({:operator_error, reason})
end
