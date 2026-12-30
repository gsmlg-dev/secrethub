defmodule SecretHub.Web.Prometheus do
  @moduledoc """
  Pull-only gauges for the local Core and its management endpoint.

  Scraping runs the normal readiness probes, including the Vault's durable
  key check. Dimensions are constants or readiness check names from Core.
  Values at the text boundary must be numbers. No user input is interpolated.
  """

  alias SecretHub.Core.Agents.ConnectionManager
  alias SecretHub.Core.{CredentialTimings, Health, OperationalMetrics}
  alias SecretHub.Shared.Schemas.Certificate
  alias SecretHub.Web.AgentEndpoint

  @memory [:total, :processes, :binary, :ets]
  @max_certificate_bytes 1_048_576

  def render do
    management = Health.management_readiness()
    secrets = Health.readiness()

    [
      vm(),
      credential_timings(),
      registry(),
      readiness(management, secrets),
      collectors(management, secrets)
    ]
  end

  defp credential_timings do
    samples = CredentialTimings.snapshot()

    [
      counter(:credential_calls_total, for({s, n, _, _} <- samples, do: {[stage: s], n})),
      counter(
        :credential_duration_microseconds_total,
        for({s, _, us, _} <- samples, do: {[stage: s], us})
      ),
      counter(:credential_slow_calls_total, for({s, _, _, n} <- samples, do: {[stage: s], n}))
    ]
  end

  defp vm do
    memory = :erlang.memory(@memory)

    [
      gauge(:beam_processes, :erlang.system_info(:process_count)),
      gauge(:beam_ports, :erlang.system_info(:port_count)),
      gauge(:beam_ets_tables, :erlang.system_info(:ets_count)),
      gauge(:beam_memory_bytes, for(kind <- @memory, do: {[kind: kind], memory[kind]})),
      case File.ls("/proc/self/fd") do
        {:ok, files} -> gauge(:process_open_fds, length(files))
        _ -> []
      end
    ]
  end

  defp registry do
    case ConnectionManager.connection_count() do
      {:ok, count} -> [gauge(:agent_registry_available, 1), gauge(:agents_connected, count)]
      :unavailable -> gauge(:agent_registry_available, 0)
    end
  end

  defp readiness(management, secrets) do
    states = Enum.map([management, secrets], &elem(&1, 1))

    ready = for s <- states, do: {[service: s.service], flag(s.ready)}

    passing =
      for s <- states, {check, result} <- s.checks do
        {[service: s.service, check: check], flag(result.status == "passing")}
      end

    [gauge(:readiness, ready), gauge(:health_check, passing)]
  end

  defp collectors(management, secrets) do
    # Avoid three more queries when both readiness probes just failed to reach PostgreSQL.
    db_up? =
      Enum.any?([management, secrets], fn {_, s} -> s.checks.database.status == "passing" end)

    db = if db_up?, do: OperationalMetrics.database(), else: :unavailable
    certs = if db_up?, do: OperationalMetrics.certificates(), else: :unavailable
    audit = if db_up?, do: OperationalMetrics.audit(), else: :unavailable
    runtime = runtime_expiry()
    results = [database: db, certificates: certs, audit: audit, runtime_server: runtime]

    available =
      for {key, result} <- results, result != :disabled do
        {[collector: key], flag(match?({:ok, _}, result))}
      end

    [
      gauge(:collector_available, available),
      database_metrics(db),
      certificate_metrics(certs, runtime),
      audit_metrics(audit)
    ]
  end

  defp database_metrics({:ok, [bytes]}), do: gauge(:database_size_bytes, bytes)
  defp database_metrics(:unavailable), do: []

  defp runtime_expiry do
    config = Application.get_env(:secrethub_web, AgentEndpoint, [])

    if config[:server] == true do
      read_expiry(config[:https][:certfile])
    else
      :disabled
    end
  end

  # Inspect only the configured public server leaf, never its private key.
  defp read_expiry(path) when is_binary(path) or is_list(path) do
    with {:ok, %{type: :regular, size: size}} when size in 1..@max_certificate_bytes <-
           File.stat(path),
         {:ok, pem} <- File.read(path),
         {:ok, %{valid_until: %DateTime{} = expires}} <- Certificate.from_pem(pem) do
      {:ok, expires}
    else
      _ -> :unavailable
    end
  end

  defp read_expiry(_), do: :unavailable

  defp certificate_metrics(certs, runtime) do
    {expiries, crl} =
      case certs do
        {:ok, [agent, ca, crl]} -> {[agent: agent, client_auth_ca: ca], crl}
        :unavailable -> {[], nil}
      end

    server =
      case runtime do
        {:ok, timestamp} -> [runtime_server: timestamp]
        _ -> []
      end

    samples =
      for {kind, timestamp} <- expiries ++ server, timestamp != nil do
        {[kind: kind], unix(timestamp)}
      end

    [
      gauge(:certificate_expiry_timestamp_seconds, samples),
      if(crl, do: gauge(:crl_next_update_timestamp_seconds, unix(crl)), else: [])
    ]
  end

  defp audit_metrics({:ok, [events, bytes, quarantined, unknown, unhealthy, oldest]}) do
    [
      gauge(:audit_pending_events, events),
      gauge(:audit_pending_bytes, bytes),
      gauge(:audit_quarantined_events, quarantined),
      gauge(:audit_unknown_agents, unknown),
      gauge(:audit_unhealthy_agents, unhealthy),
      if(is_integer(oldest),
        do: gauge(:audit_oldest_pending_age_seconds, oldest / 1000),
        else: []
      )
    ]
  end

  defp audit_metrics(:unavailable), do: []

  defp unix(%NaiveDateTime{} = datetime),
    do: DateTime.to_unix(DateTime.from_naive!(datetime, "Etc/UTC"))

  defp unix(%DateTime{} = datetime), do: DateTime.to_unix(datetime)

  defp flag(true), do: 1
  defp flag(false), do: 0

  defp gauge(_, []), do: []
  defp gauge(name, value) when is_number(value), do: gauge(name, [{[], value}])

  defp gauge(name, samples), do: series(name, samples, "gauge")

  defp counter(_, []), do: []
  defp counter(name, samples), do: series(name, samples, "counter")

  defp series(name, samples, kind) do
    metric = "secrethub_#{name}"

    [
      "# TYPE ",
      metric,
      " ",
      kind,
      "\n",
      Enum.map(samples, fn {tags, value} when is_number(value) ->
        [metric, labels(tags), " ", to_string(value), "\n"]
      end)
    ]
  end

  defp labels([]), do: []
  defp labels(tags), do: ["{", Enum.map_join(tags, ",", fn {k, v} -> ~s(#{k}="#{v}") end), "}"]
end
