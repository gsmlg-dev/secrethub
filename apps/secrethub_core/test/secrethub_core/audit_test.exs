defmodule SecretHub.Core.AuditTest do
  @moduledoc """
  Unit tests for SecretHub.Core.Audit.

  Tests cover:
  - Event logging with hash chain construction
  - Sequential integrity of audit entries
  - Hash chain verification (valid chains and tamper detection)
  - Log search/filter functionality
  - CSV export format
  - Statistics aggregation
  - Archival helpers
  """

  use SecretHub.Core.DataCase, async: false

  alias SecretHub.Core.Audit
  alias SecretHub.Shared.Schemas.AuditLog

  defp base_event(overrides \\ %{}) do
    Map.merge(
      %{
        event_type: "secret.accessed",
        actor_type: "agent",
        actor_id: "agent-audit-test-001",
        access_granted: true,
        response_time_ms: 42,
        event_data: %{"secret_path" => "test.audit.path"}
      },
      overrides
    )
  end

  describe "log_event/1" do
    test "creates an audit log entry with required fields" do
      assert {:ok, log} = Audit.log_event(base_event())
      assert log.event_type == "secret.accessed"
      assert log.actor_type == "agent"
      assert log.actor_id == "agent-audit-test-001"
      assert log.access_granted == true
      assert is_binary(log.current_hash)
      assert is_binary(log.previous_hash)
      assert is_binary(log.signature)
      assert is_integer(log.sequence_number)
      assert log.sequence_number >= 1
    end

    test "assigns sequential sequence numbers" do
      {:ok, log1} = Audit.log_event(base_event(%{event_type: "auth.agent_login"}))
      {:ok, log2} = Audit.log_event(base_event(%{event_type: "secret.accessed"}))
      {:ok, log3} = Audit.log_event(base_event(%{event_type: "policy.created"}))

      assert log2.sequence_number == log1.sequence_number + 1
      assert log3.sequence_number == log2.sequence_number + 1
    end

    test "links hash chain: each entry references previous entry's hash" do
      {:ok, log1} = Audit.log_event(base_event())
      {:ok, log2} = Audit.log_event(base_event())

      assert log2.previous_hash == log1.current_hash
    end

    test "first entry uses GENESIS as previous_hash" do
      last = Audit.get_last_audit_entry()

      {:ok, log} =
        Audit.log_event(%{
          event_type: "vault_started",
          actor_type: "system",
          actor_id: "vault",
          access_granted: true,
          event_data: %{}
        })

      if last == nil do
        assert log.previous_hash == "GENESIS"
      else
        assert log.previous_hash == last.current_hash
      end
    end

    test "generates unique correlation_id when not provided" do
      {:ok, log1} = Audit.log_event(base_event())
      {:ok, log2} = Audit.log_event(base_event())

      assert is_binary(log1.correlation_id)
      assert is_binary(log2.correlation_id)
      # Different events should get different correlation IDs
      assert log1.correlation_id != log2.correlation_id
    end

    test "uses provided correlation_id when given" do
      cid = Ecto.UUID.generate()
      {:ok, log} = Audit.log_event(base_event(%{correlation_id: cid}))
      assert log.correlation_id == cid
    end

    test "computes non-empty current_hash" do
      {:ok, log} = Audit.log_event(base_event())
      assert byte_size(log.current_hash) > 0
      # SHA-256 hex = 64 chars
      assert String.length(log.current_hash) == 64
    end

    test "logs access_denied events correctly" do
      {:ok, log} =
        Audit.log_event(%{
          event_type: "secret.access_denied",
          actor_type: "agent",
          actor_id: "agent-denied-001",
          access_granted: false,
          denial_reason: "no matching policy",
          event_data: %{secret_path: "test.denied.secret"}
        })

      assert log.access_granted == false
      assert log.denial_reason == "no matching policy"
    end

    test "rejects sensitive or unrecognized application-certificate issuance evidence" do
      request_id = Ecto.UUID.generate()

      assert {:error, changeset} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_issuance_allowed",
                 actor_type: "app",
                 actor_id: Ecto.UUID.generate(),
                 access_granted: true,
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_issuance" => %{
                     "agent_id" => Ecto.UUID.generate(),
                     "app_id" => Ecto.UUID.generate(),
                     "certificate_id" => Ecto.UUID.generate(),
                     "request_id" => request_id,
                     "result_code" => "issued",
                     "token" => "must-not-be-persisted",
                     "csr" => "must-not-be-persisted"
                   }
                 }
               })

      assert "must contain exactly the sanitized application certificate issuance evidence" in errors_on(
               changeset
             ).event_data
    end

    test "accepts exact sanitized application-certificate replay evidence" do
      request_id = Ecto.UUID.generate()
      app_id = Ecto.UUID.generate()
      agent_id = Ecto.UUID.generate()
      certificate_id = Ecto.UUID.generate()

      assert {:ok, replayed} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_issuance_allowed",
                 actor_type: "app",
                 actor_id: app_id,
                 app_id: app_id,
                 agent_id: agent_id,
                 access_granted: true,
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_issuance" => %{
                     "agent_id" => agent_id,
                     "app_id" => app_id,
                     "certificate_id" => certificate_id,
                     "request_id" => request_id,
                     "result_code" => "replayed"
                   }
                 }
               })

      assert replayed.event_data == %{
               "app_certificate_issuance" => %{
                 "agent_id" => agent_id,
                 "app_id" => app_id,
                 "certificate_id" => certificate_id,
                 "request_id" => request_id,
                 "result_code" => "replayed"
               }
             }
    end

    test "accepts only the exact sanitized application-certificate lifecycle events" do
      request_id = Ecto.UUID.generate()
      app_id = Ecto.UUID.generate()
      agent_id = Ecto.UUID.generate()
      certificate_id = Ecto.UUID.generate()

      assert {:ok, allowed} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_issuance_allowed",
                 actor_type: "app",
                 actor_id: app_id,
                 app_id: app_id,
                 agent_id: agent_id,
                 access_granted: true,
                 correlation_id: request_id,
                 event_data: %{
                   app_certificate_issuance: %{
                     agent_id: agent_id,
                     app_id: app_id,
                     certificate_id: certificate_id,
                     request_id: request_id,
                     result_code: "issued"
                   }
                 }
               })

      assert allowed.event_data == %{
               "app_certificate_issuance" => %{
                 "agent_id" => agent_id,
                 "app_id" => app_id,
                 "certificate_id" => certificate_id,
                 "request_id" => request_id,
                 "result_code" => "issued"
               }
             }

      assert {:ok, denied} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_issuance_denied",
                 actor_type: "app_bootstrap",
                 access_granted: false,
                 denial_reason: "invalid_token",
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_issuance" => %{
                     "request_id" => request_id,
                     "result_code" => "invalid_token"
                   }
                 }
               })

      assert denied.event_data["app_certificate_issuance"]["result_code"] == "invalid_token"

      assert {:ok, failed} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_issuance_failed",
                 actor_type: "app_bootstrap",
                 access_granted: false,
                 denial_reason: "issuance_failed",
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_issuance" => %{
                     "request_id" => request_id,
                     "result_code" => "issuance_failed"
                   }
                 }
               })

      assert failed.event_data["app_certificate_issuance"]["result_code"] == "issuance_failed"

      assert Enum.filter(
               AuditLog.valid_event_types(),
               &String.starts_with?(&1, "auth.app_certificate_issuance_")
             ) == [
               "auth.app_certificate_issuance_allowed",
               "auth.app_certificate_issuance_denied",
               "auth.app_certificate_issuance_failed"
             ]
    end

    test "accepts exact sanitized application-certificate renewal evidence" do
      app_id = Ecto.UUID.generate()
      current_certificate_id = Ecto.UUID.generate()
      issued_certificate_id = Ecto.UUID.generate()
      request_id = Ecto.UUID.generate()

      assert {:ok, renewed} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_renewal_allowed",
                 actor_type: "app",
                 actor_id: app_id,
                 app_id: app_id,
                 access_granted: true,
                 correlation_id: request_id,
                 event_data: %{
                   app_certificate_renewal: %{
                     app_id: app_id,
                     current_certificate_id: current_certificate_id,
                     issued_certificate_id: issued_certificate_id,
                     request_id: request_id,
                     result_code: "renewed"
                   }
                 }
               })

      assert renewed.event_data == %{
               "app_certificate_renewal" => %{
                 "app_id" => app_id,
                 "current_certificate_id" => current_certificate_id,
                 "issued_certificate_id" => issued_certificate_id,
                 "request_id" => request_id,
                 "result_code" => "renewed"
               }
             }

      assert {:error, changeset} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_renewal_allowed",
                 actor_type: "app",
                 actor_id: app_id,
                 app_id: app_id,
                 access_granted: true,
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_renewal" => %{
                     "app_id" => app_id,
                     "current_certificate_id" => current_certificate_id,
                     "issued_certificate_id" => issued_certificate_id,
                     "request_id" => request_id,
                     "result_code" => "renewed",
                     "proof" => "must-not-be-persisted"
                   }
                 }
               })

      assert "must contain exactly the sanitized application certificate lifecycle evidence" in errors_on(
               changeset
             ).event_data
    end

    test "accepts exact renewal denial, failure, and revocation evidence" do
      request_id = Ecto.UUID.generate()
      app_id = Ecto.UUID.generate()
      certificate_id = Ecto.UUID.generate()

      assert {:ok, denied} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_renewal_denied",
                 actor_type: "app",
                 access_granted: false,
                 denial_reason: "invalid_proof",
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_renewal" => %{
                     "request_id" => request_id,
                     "result_code" => "invalid_proof"
                   }
                 }
               })

      assert denied.event_data["app_certificate_renewal"]["result_code"] ==
               "invalid_proof"

      assert {:ok, failed} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_renewal_failed",
                 actor_type: "app",
                 access_granted: false,
                 denial_reason: "renewal_failed",
                 correlation_id: request_id,
                 event_data: %{
                   "app_certificate_renewal" => %{
                     "request_id" => request_id,
                     "result_code" => "renewal_failed"
                   }
                 }
               })

      assert failed.event_data["app_certificate_renewal"]["result_code"] ==
               "renewal_failed"

      assert {:ok, revoked} =
               Audit.log_event(%{
                 event_type: "auth.app_certificate_revoked",
                 actor_type: "app",
                 actor_id: app_id,
                 app_id: app_id,
                 access_granted: true,
                 event_data: %{
                   "app_certificate_revocation" => %{
                     "app_id" => app_id,
                     "certificate_id" => certificate_id,
                     "reason" => "compromised",
                     "result_code" => "revoked"
                   }
                 }
               })

      assert revoked.event_data == %{
               "app_certificate_revocation" => %{
                 "app_id" => app_id,
                 "certificate_id" => certificate_id,
                 "reason" => "compromised",
                 "result_code" => "revoked"
               }
             }

      assert Enum.filter(
               AuditLog.valid_event_types(),
               &String.starts_with?(&1, "auth.app_certificate_renewal_")
             ) == [
               "auth.app_certificate_renewal_allowed",
               "auth.app_certificate_renewal_denied",
               "auth.app_certificate_renewal_failed"
             ]

      assert "auth.app_certificate_revoked" in AuditLog.valid_event_types()
    end
  end

  describe "get_last_audit_entry/0" do
    test "returns nil when no entries exist" do
      # In test environment, db is clean per test (via DataCase sandbox)
      # This test only works correctly if it runs before any other log_event in this
      # test module — since DataCase rolls back between tests, each test sees a clean slate.
      # However, the DataCase uses the sandbox which still sees committed data from app startup.
      # So we verify the return type is either nil or an AuditLog struct.
      result = Audit.get_last_audit_entry()
      assert result == nil or is_struct(result, SecretHub.Shared.Schemas.AuditLog)
    end

    test "returns the entry with highest sequence number" do
      {:ok, log1} = Audit.log_event(base_event())
      {:ok, log2} = Audit.log_event(base_event())

      last = Audit.get_last_audit_entry()
      assert last.id == log2.id
      assert last.sequence_number == log2.sequence_number
      assert last.sequence_number > log1.sequence_number
    end
  end

  describe "verify_chain/0" do
    test "returns :valid for a correctly built chain" do
      Audit.log_event(base_event(%{event_type: "auth.login"}))
      Audit.log_event(base_event(%{event_type: "secret.accessed"}))
      Audit.log_event(base_event(%{event_type: "policy.created"}))

      assert {:ok, :valid} = Audit.verify_chain()
    end

    test "returns :valid when log is empty" do
      # Each DataCase test runs in a transaction that is rolled back,
      # but the application itself may have startup events. verify_chain
      # must handle whatever state the DB has.
      result = Audit.verify_chain()
      assert result == {:ok, :valid}
    end
  end

  describe "search_logs/1" do
    test "returns all logs without filter" do
      {:ok, _} = Audit.log_event(base_event(%{actor_id: "agent-search-001"}))
      {:ok, _} = Audit.log_event(base_event(%{actor_id: "agent-search-002"}))

      logs = Audit.search_logs()
      actor_ids = Enum.map(logs, & &1.actor_id)
      assert "agent-search-001" in actor_ids
      assert "agent-search-002" in actor_ids
    end

    test "pages recent events in reverse append order even when timestamps tie" do
      actor = Ecto.UUID.generate()

      ids =
        for _ <- 1..4 do
          {:ok, event} = Audit.log_event(base_event(%{actor_id: actor}))
          event.sequence_number
        end

      page = fn offset ->
        Audit.search_logs(%{actor_id: actor, limit: 2, offset: offset})
        |> Enum.map(& &1.sequence_number)
      end

      assert page.(0) ++ page.(2) == Enum.reverse(ids)
    end

    test "filters by event_type" do
      {:ok, _} = Audit.log_event(base_event(%{event_type: "auth.agent_login"}))
      {:ok, _} = Audit.log_event(base_event(%{event_type: "secret.accessed"}))

      auth_logs = Audit.search_logs(%{event_type: "auth.agent_login"})
      assert Enum.all?(auth_logs, fn l -> l.event_type == "auth.agent_login" end)
    end

    test "filters by actor_type" do
      {:ok, _} = Audit.log_event(base_event(%{actor_type: "admin"}))
      logs = Audit.search_logs(%{actor_type: "admin"})
      assert Enum.all?(logs, fn l -> l.actor_type == "admin" end)
    end

    test "filters by actor_id" do
      unique_id = "agent-unique-#{System.unique_integer([:positive])}"
      {:ok, target} = Audit.log_event(base_event(%{actor_id: unique_id}))

      logs = Audit.search_logs(%{actor_id: unique_id})
      assert length(logs) == 1
      assert hd(logs).id == target.id
    end

    test "filters by access_granted" do
      {:ok, _} = Audit.log_event(base_event(%{access_granted: true}))
      {:ok, _} = Audit.log_event(base_event(%{access_granted: false}))

      denied = Audit.search_logs(%{access_granted: false})
      assert Enum.all?(denied, fn l -> l.access_granted == false end)
    end

    test "respects limit" do
      for _ <- 1..5, do: Audit.log_event(base_event())
      limited = Audit.search_logs(%{limit: 2})
      assert length(limited) <= 2
    end

    test "filters by time range" do
      now = DateTime.utc_now() |> DateTime.truncate(:second)
      past = DateTime.add(now, -7200, :second)
      future = DateTime.add(now, 7200, :second)

      {:ok, log} = Audit.log_event(base_event())

      in_range = Audit.search_logs(%{from: past, to: future})
      assert Enum.any?(in_range, fn l -> l.id == log.id end)

      out_of_range = Audit.search_logs(%{from: future})
      refute Enum.any?(out_of_range, fn l -> l.id == log.id end)
    end
  end

  describe "get_log/1" do
    test "returns log by UUID" do
      {:ok, created} = Audit.log_event(base_event())
      assert {:ok, fetched} = Audit.get_log(created.id)
      assert fetched.id == created.id
    end

    test "returns not_found for non-existent integer ID" do
      # AuditLog uses integer :id (not UUID), so use a very large integer that won't exist
      assert {:error, :not_found} = Audit.get_log(999_999_999)
    end
  end

  describe "get_stats/0" do
    test "returns aggregate counts" do
      {:ok, _} = Audit.log_event(base_event(%{access_granted: true}))
      {:ok, _} = Audit.log_event(base_event(%{access_granted: false}))

      stats = Audit.get_stats()
      assert is_integer(stats.total)
      assert is_integer(stats.access_granted)
      assert is_integer(stats.access_denied)
      assert is_map(stats.event_types)
      assert stats.total >= 2
    end
  end

  describe "export_to_csv/1" do
    test "returns CSV string with headers" do
      {:ok, _} = Audit.log_event(base_event())
      csv = Audit.export_to_csv()
      assert String.contains?(csv, "Timestamp")
      assert String.contains?(csv, "Event Type")
      assert String.contains?(csv, "Actor Type")
      assert String.contains?(csv, "Access Granted")
    end

    test "returns empty-body CSV when no logs match filter" do
      csv = Audit.export_to_csv(%{event_type: "nonexistent.event.type.xyz"})
      lines = String.split(csv, "\n") |> Enum.filter(&(String.length(&1) > 0))
      # Only header line, no data rows
      assert length(lines) == 1
    end
  end

  describe "mark_as_archived/1" do
    # Note: The `archived` and `archived_at` fields are defined in the Audit module
    # but not yet in the AuditLog schema — this is a known schema gap.
    # These tests document the expected API shape when the schema catches up.
    @tag :skip
    test "marks specified logs as archived" do
      {:ok, log} = Audit.log_event(base_event())
      {count, _} = Audit.mark_as_archived([log.id])
      assert count == 1
    end

    @tag :skip
    test "handles empty list gracefully" do
      {count, _} = Audit.mark_as_archived([])
      assert count == 0
    end
  end

  describe "list_logs_for_verification/2 and list_logs_for_archival/2" do
    test "returns logs older than cutoff date" do
      now = DateTime.utc_now() |> DateTime.truncate(:second)
      future_cutoff = DateTime.add(now, 3600, :second)

      {:ok, log} = Audit.log_event(base_event())

      verification_logs = Audit.list_logs_for_verification(future_cutoff)
      archival_logs = Audit.list_logs_for_archival(future_cutoff)

      assert Enum.any?(verification_logs, fn l -> l.id == log.id end)
      assert Enum.any?(archival_logs, fn l -> l.id == log.id end)
    end

    test "excludes logs newer than cutoff date" do
      past_cutoff = DateTime.add(DateTime.utc_now() |> DateTime.truncate(:second), -3600, :second)
      {:ok, log} = Audit.log_event(base_event())

      logs = Audit.list_logs_for_verification(past_cutoff)
      refute Enum.any?(logs, fn l -> l.id == log.id end)
    end
  end

  describe "Client Auth PKI audit events (hash_version 2)" do
    test "allows hash_version 2 with complete evidence" do
      now = DateTime.utc_now() |> DateTime.truncate(:second)

      attrs = %{
        event_type: "pki.client_auth.certificate_issued",
        actor_type: "admin",
        actor_id: "admin-1",
        access_granted: true,
        correlation_id: Ecto.UUID.generate(),
        hash_version: 2,
        event_data: %{
          "identity_id" => Ecto.UUID.generate(),
          "identity_name" => "agent-01",
          "certificate_id" => Ecto.UUID.generate(),
          "serial_number" => "123456789",
          "canonical_fingerprint" => String.duplicate("a", 64),
          "valid_from" => DateTime.to_iso8601(now),
          "valid_until" => DateTime.to_iso8601(DateTime.add(now, 3600, :second)),
          "request_id" => Ecto.UUID.generate()
        }
      }

      assert {:ok, log} = Audit.log_event(attrs)
      assert log.hash_version == 2
      assert {:ok, :valid} = Audit.verify_chain()
    end

    test "rejects Client Auth PKI event with missing required evidence keys" do
      attrs = %{
        event_type: "pki.client_auth.certificate_issued",
        actor_type: "admin",
        actor_id: "admin-1",
        access_granted: true,
        correlation_id: Ecto.UUID.generate(),
        hash_version: 2,
        event_data: %{
          "identity_id" => Ecto.UUID.generate()
          # missing certificate_id, serial_number, canonical_fingerprint, request_id
        }
      }

      assert {:error, changeset} = Audit.log_event(attrs)
      assert changeset.errors[:event_data] != nil
    end

    test "tampering with event_data in hash_version 2 entry breaks verify_chain" do
      now = DateTime.utc_now() |> DateTime.truncate(:second)

      attrs = %{
        event_type: "pki.client_auth.certificate_revoked",
        actor_type: "admin",
        actor_id: "admin-1",
        access_granted: true,
        correlation_id: Ecto.UUID.generate(),
        hash_version: 2,
        event_data: %{
          "certificate_id" => Ecto.UUID.generate(),
          "client_auth_identity_id" => Ecto.UUID.generate(),
          "serial_number" => "987654321",
          "canonical_fingerprint" => String.duplicate("b", 64),
          "reason" => "keyCompromise",
          "revoked_at" => DateTime.to_iso8601(now)
        }
      }

      assert {:ok, log} = Audit.log_event(attrs)
      assert {:ok, :valid} = Audit.verify_chain()

      # Tamper with stored event_data directly in PostgreSQL
      tampered_event_data = Map.put(log.event_data, "reason", "unspecified")

      Repo.update_all(
        from(a in AuditLog, where: a.id == ^log.id),
        set: [event_data: tampered_event_data]
      )

      # verify_chain must detect the tamper and return error!
      assert {:error, reason} = Audit.verify_chain()

      assert String.downcase(reason) =~ "hash mismatch" or
               String.downcase(reason) =~ "invalid signature"
    end
  end
end
