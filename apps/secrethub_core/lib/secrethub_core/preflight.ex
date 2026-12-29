defmodule SecretHub.Core.Preflight do
  @moduledoc "Read-only, redacted release checks. Migrations remain a separate explicit step."

  alias SecretHub.Core.Audit
  alias SecretHub.Core.Audit.SigningKeys
  alias SecretHub.Core.Repo

  def run do
    Application.load(:secrethub_core)
    Application.load(:secrethub_web)

    schema = with_repo(&schema_supported?/1, false)
    runtime_checks() |> Map.put(:database_schema, schema) |> report()
  end

  @doc """
  Verify a populated ledger with the proposed runtime keys before rotation or
  recovery. A fresh installation uses the ordinary startup preflight instead.
  """
  def verify_audit do
    Application.load(:secrethub_core)
    with_repo(&audit_checks/1, audit_status(false, false)) |> report()
  end

  defp with_repo(check, fallback) do
    case Ecto.Migrator.with_repo(Repo, check) do
      {:ok, result, _} -> result
      _ -> fallback
    end
  rescue
    _ -> fallback
  catch
    _, _ -> fallback
  end

  @doc false
  def audit_checks(repo) do
    {:ok, result} =
      repo.transaction(
        fn ->
          # Raw rows, pruning anchors and tombstones must agree on one snapshot.
          repo.query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
          schema = schema_supported?(repo)

          valid =
            schema and repo.exists?(SecretHub.Shared.Schemas.AuditLog) and
              Audit.verify_chain() == {:ok, :valid}

          audit_status(schema, valid)
        end,
        timeout: :timer.minutes(15)
      )

    result
  end

  defp audit_status(schema, valid) do
    %{
      database_schema: schema,
      audit_history: valid,
      audit_signing_key: signing_key_valid?(Application.get_all_env(:secrethub_core))
    }
  end

  defp signing_key_valid?(config), do: match?({:ok, %{version: 2}}, SigningKeys.active(config))

  defp report(checks) do
    passed = Enum.all?(checks, fn {_, passed} -> passed end)
    IO.puts(Jason.encode!(%{role: "core", passed: passed, checks: checks}))
    if passed, do: :ok, else: System.stop(1)
  end

  def runtime_checks do
    config = Application.get_all_env(:secrethub_core)
    endpoint = Application.get_env(:secrethub_web, SecretHub.Web.Endpoint, [])
    machine = Application.get_env(:secrethub_web, SecretHub.Web.MachineEndpoint, [])
    agent = Application.get_env(:secrethub_web, SecretHub.Web.AgentEndpoint, [])

    %{
      role: Keyword.get(config, :launch_profile) == :single_operator,
      audit_signing_key: signing_key_valid?(config),
      database_input:
        is_binary(Keyword.get(Application.get_env(:secrethub_core, Repo, []), :url)),
      management_origin: endpoint[:url][:scheme] == "https",
      management_transport:
        endpoint[:http][:ip] != {0, 0, 0, 0} and endpoint[:trusted_proxy_ips] not in [nil, []],
      # Optional listeners do not require runtime material while disabled.
      machine_listener: machine[:server] in [nil, false],
      agent_mtls:
        agent[:server] in [nil, false] or
          (agent[:server] == true and agent[:http] in [nil, false] and
             tls_files_readable?(agent[:https])),
      human_disabled: not Application.get_env(:secrethub_human, :enabled, false),
      features:
        Keyword.get(config, :enabled_features) ==
          [:static_secrets, :client_auth_pki, :public_trust, :acme],
      temporary_directory: writable_tmp?()
    }
  rescue
    _ -> %{runtime_configuration: false}
  end

  def schema_supported?(repo \\ Repo) do
    expected =
      :secrethub_core
      |> Application.app_dir("priv/repo/migrations")
      |> Path.join("*.exs")
      |> Path.wildcard()
      |> Enum.map(fn path ->
        path |> Path.basename() |> String.split("_", parts: 2) |> hd() |> String.to_integer()
      end)
      |> MapSet.new()

    case repo.query("SELECT version FROM schema_migrations", [], timeout: 5000) do
      {:ok, %{rows: rows}} -> MapSet.new(List.flatten(rows)) == expected
      _ -> false
    end
  rescue
    _ -> false
  end

  defp tls_files_readable?(https) when is_list(https) do
    transport = get_in(https, [:thousand_island_options, :transport_options]) || []

    paths = [https[:certfile], https[:keyfile], transport[:cacertfile]]

    Enum.all?(paths, fn path ->
      case path && File.open(path, [:read]) do
        {:ok, file} ->
          File.close(file)
          true

        _ ->
          false
      end
    end) and transport[:verify] == :verify_peer and transport[:fail_if_no_peer_cert] == false and
      not Keyword.has_key?(transport, :verify_fun)
  end

  defp tls_files_readable?(_), do: false

  defp writable_tmp? do
    case System.tmp_dir() do
      nil ->
        false

      path ->
        probe = Path.join(path, ".secrethub-preflight-" <> Ecto.UUID.generate())

        case File.open(probe, [:write, :exclusive]) do
          {:ok, file} ->
            File.close(file)
            File.rm(probe)
            true

          _ ->
            false
        end
    end
  end
end
