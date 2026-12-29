defmodule SecretHub.Core.OperationalMetrics do
  @moduledoc """
  Fixed-size, read-only database snapshots for the management scraper.
  An unavailable collector never reports an invented zero. No query retrieves
  individual certificates, Agent identifiers, event payloads or signing material.
  """

  alias SecretHub.Core.Repo

  @timeout 1_000

  def database do
    one("SELECT pg_database_size(current_database())")
  end

  # Only current bindings count. Preserve expired leaves in the minimum until
  # replacement, revocation or retirement so an overdue renewal stays visible.
  def certificates do
    one("""
    SELECT
      (SELECT min(c.valid_until) FROM agents a
       JOIN certificates c ON c.id = a.certificate_id AND c.entity_id = a.agent_id
       WHERE c.cert_type = 'agent_client' AND NOT c.revoked
         AND a.status IN ('certificate_issued', 'connect_info_delivered', 'trusted_connecting',
                          'trusted_connected', 'active', 'disconnected')),
      min(c.valid_until) FILTER (WHERE NOT c.revoked),
      min(r.next_update)
    FROM client_auth_authorities ca
    LEFT JOIN certificates c ON c.id = ca.ca_certificate_id
    LEFT JOIN client_auth_crls r ON r.id = ca.current_crl_id
    WHERE ca.status = 'active'
    """)
  end

  # The operator UI limits its report page to 100 Agents. Aggregate across
  # all enrolled Agents here, applying the same five-minute freshness window.
  # Optional oldest_pending_age_ms is a duration as observed by the Agent.
  def audit do
    one("""
    WITH reports AS (
      SELECT CASE WHEN a.status IN ('active', 'trusted_connected')
        AND h.received_at >= (now() AT TIME ZONE 'UTC') - interval '300 seconds'
        AND h.status ?& ARRAY['journal_status','pending_events','pending_bytes','quarantined_events']
        THEN h.status END AS report
      FROM agents a
      LEFT JOIN access_audit_agent_health h ON h.agent_id = a.agent_id
      WHERE a.certificate_id IS NOT NULL
        AND a.status IN ('certificate_issued', 'connect_info_delivered', 'trusted_connecting',
                         'trusted_connected', 'active', 'disconnected')
    )
    SELECT coalesce(sum((report->>'pending_events')::bigint), 0)::bigint,
           coalesce(sum((report->>'pending_bytes')::bigint), 0)::bigint,
           coalesce(sum((report->>'quarantined_events')::bigint), 0)::bigint,
           count(*) FILTER (WHERE report IS NULL),
           count(*) FILTER (WHERE report->>'journal_status' <> 'healthy'),
           max((report->>'oldest_pending_age_ms')::bigint) FILTER
             (WHERE (report->>'pending_events')::bigint > 0)
    FROM reports
    """)
  end

  defp one(sql) do
    case Repo.query(sql, [], timeout: @timeout, pool_timeout: @timeout, log: false) do
      {:ok, %{rows: [row]}} -> {:ok, row}
      _ -> :unavailable
    end
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error, RuntimeError] -> :unavailable
  catch
    :exit, _ -> :unavailable
  end
end
