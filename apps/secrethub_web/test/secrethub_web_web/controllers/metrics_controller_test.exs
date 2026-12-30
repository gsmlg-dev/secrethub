defmodule SecretHub.Web.MetricsControllerTest do
  use SecretHub.Web.ConnCase, async: false

  alias SecretHub.Core.{Repo, Vault.SealState}
  alias SecretHub.Shared.Schemas.{Agent, Certificate, ClientAuthAuthority, ClientAuthCrl}
  alias SecretHub.Web.AgentEndpoint

  @path "/admin/metrics"

  test "scrape is text with fixed dimensions and follows live Vault readiness", %{conn: conn} do
    start_supervised!(SealState)
    wait_loaded(150)
    {:ok, shares} = SealState.initialize(3, 2)

    response = conn |> put_req_header("accept", "text/plain; version=0.0.4") |> get(@path)
    body = response(response, 200)
    assert get_resp_header(response, "cache-control") == ["no-store"]

    assert ["text/plain; version=0.0.4; charset=utf-8"] =
             get_resp_header(response, "content-type")

    assert body =~ ~s(secrethub_readiness{service="management"} 1\n)
    assert body =~ ~s(secrethub_readiness{service="secrets"} 0\n)
    assert body =~ ~s(secrethub_health_check{service="secrets",check="seal_status"} 0\n)
    assert body =~ ~s(secrethub_collector_available{collector="database"} 1\n)
    assert body =~ ~r/^secrethub_database_size_bytes [1-9]\d*$/m
    assert body =~ ~r/^secrethub_beam_memory_bytes\{kind="ets"\} [1-9]\d*$/m
    assert body =~ ~r/^secrethub_beam_ets_tables [1-9]\d*$/m
    assert body =~ ~r/^secrethub_beam_processes [1-9]\d*$/m
    assert body =~ ~r/^secrethub_beam_ports [1-9]\d*$/m
    assert body =~ ~r/^secrethub_agent_registry_available [01]$/m
    assert String.ends_with?(body, "\n")
    assert_unique_series(body)

    Enum.each(Enum.take(shares, 2), fn share -> assert {:ok, _} = SealState.unseal(share) end)
    assert scrape() =~ ~s(secrethub_health_check{service="secrets",check="seal_status"} 1\n)
  end

  test "the optional profile exposes only fixed cumulative counters" do
    alias SecretHub.Core.CredentialTimings
    refute scrape() =~ "secrethub_credential_calls_total"
    :ok = CredentialTimings.install()
    on_exit(&CredentialTimings.uninstall/0)
    CredentialTimings.run(:read, fn -> Repo.query!("SELECT $1::text", ["metric-canary"]) end)
    body = scrape()
    assert body =~ "# TYPE secrethub_credential_calls_total counter"
    assert body =~ ~s(secrethub_credential_calls_total{stage="read"} 1\n)
    assert body =~ ~s(secrethub_credential_calls_total{stage="query"} 1\n)
    refute body =~ "metric-canary"
    assert_unique_series(body)
  end

  test "a forged proxy header cannot authorize the scrape", %{conn: conn} do
    conn =
      conn
      |> Map.put(:remote_ip, {203, 0, 113, 8})
      |> put_req_header("x-forwarded-for", "127.0.0.1")
      |> put_req_header("x-ssl-client-verify", "SUCCESS")
      |> get(@path)

    refute response(conn, 403) =~ "secrethub_"
  end

  test "unavailable database omits stale values and keeps the target scrapeable" do
    repo = Repo.put_dynamic_repo(:missing_metrics_repo)

    try do
      body = scrape()
      assert body =~ ~s(secrethub_readiness{service="management"} 0\n)
      assert body =~ ~s(secrethub_readiness{service="secrets"} 0\n)

      for collector <- ~w(database certificates audit) do
        assert body =~ ~s(secrethub_collector_available{collector="#{collector}"} 0\n)
      end

      refute body =~ "secrethub_database_size_bytes"
      refute body =~ "secrethub_audit_pending_events"
      refute body =~ "missing_metrics_repo"
    after
      Repo.put_dynamic_repo(repo)
    end
  end

  test "aggregate journal reports exclude disconnected, missing and stale Agents and omit identifiers" do
    now = DateTime.utc_now()
    expiry = DateTime.add(now, 5000) |> DateTime.truncate(:second)

    for {id, status, age} <- [
          {"canary-first", :trusted_connected, 5},
          {"canary-second", :active, 10},
          {"canary-stale", :active, 400},
          {"canary-offline", :disconnected, 1},
          {"canary-missing", :active, nil},
          {"canary-revoked", :revoked, 1}
        ] do
      leaf =
        certificate(
          id,
          :agent_client,
          if(status == :revoked, do: DateTime.add(expiry, -200), else: expiry)
        )

      Repo.insert!(%Agent{agent_id: id, name: id, certificate_id: leaf.id, status: status})

      if age do
        report = %{
          "pending_events" => 3,
          "pending_bytes" => 420,
          "quarantined_events" => 1,
          "journal_status" => "quarantined",
          "oldest_pending_age_ms" => 1500
        }

        Repo.insert_all("access_audit_agent_health", [
          %{agent_id: id, status: report, received_at: DateTime.add(now, -age)}
        ])
      end
    end

    body = scrape()
    assert body =~ ~s(secrethub_collector_available{collector="audit"} 1\n)
    assert body =~ "secrethub_audit_pending_events 6\n"
    assert body =~ "secrethub_audit_pending_bytes 840\n"
    assert body =~ "secrethub_audit_quarantined_events 2\n"
    assert body =~ "secrethub_audit_unhealthy_agents 2\n"
    assert body =~ "secrethub_audit_unknown_agents 3\n"
    assert body =~ "secrethub_audit_oldest_pending_age_seconds 1.5\n"

    assert body =~
             ~s(secrethub_certificate_expiry_timestamp_seconds{kind="agent"} #{DateTime.to_unix(expiry)}\n)

    refute body =~ "canary"
    assert_unique_series(body)
  end

  test "journal totals include Agents beyond the UI page and omit unreported durations" do
    now = DateTime.utc_now()
    expiry = DateTime.add(now, 3600) |> DateTime.truncate(:second)

    status = %{
      "pending_events" => 1,
      "pending_bytes" => 10,
      "quarantined_events" => 0,
      "journal_status" => "healthy"
    }

    rows =
      for i <- 1..101 do
        id = "canary-fleet-#{i}"
        cert = certificate(id, :agent_client, expiry)
        Repo.insert!(%Agent{agent_id: id, name: id, status: :active, certificate_id: cert.id})
        %{agent_id: id, status: status, received_at: now}
      end

    Repo.insert_all("access_audit_agent_health", rows)
    body = scrape()
    assert body =~ "secrethub_audit_pending_events 101\n"
    assert body =~ "secrethub_audit_pending_bytes 1010\n"
    assert body =~ "secrethub_audit_unknown_agents 0\n"
    refute body =~ "secrethub_audit_oldest_pending_age_seconds"
    refute body =~ "canary-fleet"
    assert_unique_series(body)
  end

  test "only the active authority and current CRL contribute timestamps" do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    expiry = DateTime.add(now, 86_400)
    refresh = DateTime.add(now, 3600)
    ca = certificate("canary-ca", :client_auth_ca, expiry)

    authority =
      Repo.insert!(%ClientAuthAuthority{
        name: "canary-ca",
        status: "active",
        ca_certificate_id: ca.id
      })

    current =
      Repo.insert!(%ClientAuthCrl{
        authority_id: authority.id,
        issuer_certificate_id: ca.id,
        this_update: now,
        next_update: refresh,
        crl_number: 1,
        generation: 1,
        crl_pem: "canary-pem",
        crl_der_sha256: String.duplicate("f", 64)
      })

    authority = authority |> Ecto.Changeset.change(current_crl_id: current.id) |> Repo.update!()
    body = scrape()

    assert body =~
             ~s(secrethub_certificate_expiry_timestamp_seconds{kind="client_auth_ca"} #{DateTime.to_unix(expiry)}\n)

    assert body =~ "secrethub_crl_next_update_timestamp_seconds #{DateTime.to_unix(refresh)}\n"
    refute body =~ "canary"
    authority |> Ecto.Changeset.change(status: "disabled") |> Repo.update!()
    refute scrape() =~ "secrethub_crl_next_update_timestamp_seconds"
  end

  @tag :tmp_dir
  test "runtime leaf expiry is optional and malformed files expose no failed input", %{
    tmp_dir: dir
  } do
    prev = Application.get_env(:secrethub_web, AgentEndpoint)

    on_exit(fn ->
      if prev,
        do: Application.put_env(:secrethub_web, AgentEndpoint, prev),
        else: Application.delete_env(:secrethub_web, AgentEndpoint)
    end)

    Application.put_env(:secrethub_web, AgentEndpoint, server: false)
    refute scrape() =~ "runtime_server"
    path = Path.join(dir, "canary.pem")
    Application.put_env(:secrethub_web, AgentEndpoint, server: true, https: [certfile: path])
    File.write!(path, "canary-malformed")
    body = scrape()
    assert body =~ ~s(secrethub_collector_available{collector="runtime_server"} 0\n)
    refute body =~ "canary"

    pem =
      X509.PrivateKey.new_ec(:secp256r1)
      |> X509.Certificate.self_signed("/CN=canary")
      |> X509.Certificate.to_pem()

    File.write!(path, pem)
    {:ok, %{valid_until: expiry}} = Certificate.from_pem(pem)
    body = scrape()
    assert body =~ ~s(secrethub_collector_available{collector="runtime_server"} 1\n)

    assert body =~
             ~s(secrethub_certificate_expiry_timestamp_seconds{kind="runtime_server"} #{DateTime.to_unix(expiry)}\n)

    refute body =~ "canary"
  end

  defp scrape, do: build_conn() |> get(@path) |> response(200)

  defp certificate(id, kind, until) do
    Repo.insert!(%Certificate{
      cert_type: kind,
      entity_id: id,
      serial_number: id,
      fingerprint: id,
      certificate_pem: "canary-pem",
      issuer: "canary",
      subject: id,
      common_name: id,
      valid_from: DateTime.add(until, -90_000),
      valid_until: until
    })
  end

  defp assert_unique_series(body) do
    lines = String.split(body, "\n", trim: true)
    types = Enum.filter(lines, &String.starts_with?(&1, "# TYPE "))
    assert Enum.uniq(types) == types

    samples =
      for line <- lines, not String.starts_with?(line, "#") do
        [name, value] = String.split(line)
        assert {_, ""} = Float.parse(value)
        metric = hd(String.split(name, "{"))
        kind = if String.ends_with?(metric, "_total"), do: "counter", else: "gauge"
        assert "# TYPE #{metric} #{kind}" in types
        name
      end

    assert Enum.uniq(samples) == samples
  end

  defp wait_loaded(0), do: flunk("Vault failed to load")

  defp wait_loaded(left) do
    if SealState.status().state == :loading do
      Process.sleep(10)
      wait_loaded(left - 1)
    end
  end
end
