defmodule SecretHub.Web.OperatorConfig do
  @moduledoc "Runtime checks for the opt-in, local-only operator listener."

  alias SecretHub.Core.Operator.{Devices, Proof}
  alias SecretHub.Shared.{RuntimeConfig, RuntimeSecrets}

  def load!(role) do
    unless role in [:core, :all], do: raise(ArgumentError, "operator: core_required")

    origin =
      RuntimeConfig.https_origin!(
        "SECRET_HUB_OPERATOR_ORIGIN",
        RuntimeSecrets.read!("SECRET_HUB_OPERATOR_ORIGIN")
      )

    port = RuntimeConfig.port!("SECRET_HUB_OPERATOR_PORT", 4667)
    check_listeners!(origin, port, role)

    environment_id = identifier!("SECRET_HUB_OPERATOR_ENVIRONMENT_ID")
    devices_file = System.get_env("SECRET_HUB_OPERATOR_DEVICES_FILE")

    unless is_binary(devices_file) and Path.type(devices_file) == :absolute and
             match?({:ok, _}, Devices.load(devices_file, environment_id)) do
      raise ArgumentError, "SECRET_HUB_OPERATOR_DEVICES_FILE: invalid_registry"
    end

    token = RuntimeSecrets.read!("SECRET_HUB_OPERATOR_PROXY_TOKEN")

    unless Regex.match?(~r/\A[0-9a-f]{64}\z/, token) do
      raise ArgumentError, "SECRET_HUB_OPERATOR_PROXY_TOKEN: expected_32_random_bytes_as_hex"
    end

    [
      server: true,
      http: [ip: {127, 0, 0, 1}, port: port],
      url: [scheme: "https", host: origin.host, port: origin.port],
      operator:
        Map.merge(transaction_config!(), %{
          origin: URI.to_string(origin),
          proxy_token_hash: :crypto.hash(:sha256, token),
          devices_file: devices_file,
          environment_id: environment_id,
          node_ref: identifier!("SECRET_HUB_OPERATOR_NODE_REF"),
          vault_ref: identifier!("SECRET_HUB_OPERATOR_VAULT_REF")
        })
    ]
  end

  @doc "The optional provider config stays outside the public endpoint profile."
  def push_config(%{transactions: true, authorizations: true} = config) do
    if enabled?("SECRET_HUB_OPERATOR_PUSH_ENABLED") do
      providers = SecretHub.Core.Operator.Push.Provider.load!()
      if map_size(providers) == 0, do: raise(ArgumentError, "missing notification providers")
      Map.put(Map.take(config, [:environment_id, :issuer_sha256]), :providers, providers)
    end
  rescue
    _ ->
      require Logger
      Logger.warning("operator: invalid notification configuration, push disabled")
      nil
  end

  def push_config(_), do: nil

  defp transaction_config! do
    if enabled?("SECRET_HUB_OPERATOR_PAIRING") do
      ca_path = System.fetch_env!("SECRET_HUB_OPERATOR_CLIENT_CA")

      if Path.type(ca_path) != :absolute,
        do: raise(ArgumentError, "operator: absolute_ca_path_required")

      ca = ca_path |> File.read!() |> Proof.ca!()
      pin = System.fetch_env!("SECRET_HUB_OPERATOR_ROOT_SHA256")
      key = RuntimeSecrets.read!("SECRET_HUB_OPERATOR_SESSION_KEY")

      unless Enum.all?([pin, key], &Regex.match?(~r/\A[0-9a-f]{64}\z/, &1)),
        do: raise(ArgumentError, "operator: invalid_pin_or_session_key")

      vault_enabled = enabled?("SECRET_HUB_OPERATOR_VAULT")

      if vault_enabled and not enabled?("SECRET_HUB_OPERATOR_SINGLE_CORE"),
        do: raise(ArgumentError, "operator: require_single_core")

      %{
        transactions: true,
        authorizations: enabled?("SECRET_HUB_OPERATOR_AUTHORIZATIONS"),
        client_ca: ca,
        issuer_sha256: Proof.hex(X509.Certificate.to_der(ca)),
        root_sha256: pin,
        session_key: key,
        vault_enabled: vault_enabled
      }
    else
      %{transactions: false}
    end
  end

  defp enabled?(key) do
    case System.get_env(key) do
      value when value in [nil, "false", "0"] -> false
      value when value in ["true", "1"] -> true
      _ -> raise ArgumentError, "invalid operator feature flag"
    end
  end

  defp identifier!(name) do
    value = RuntimeSecrets.read!(name)
    if Devices.identifier?(value), do: value, else: raise(ArgumentError, "#{name}: invalid_id")
  end

  defp check_listeners!(origin, port, role) do
    other_ports = [
      RuntimeConfig.port!("PORT", 4664),
      RuntimeConfig.port!("SECRET_HUB_AGENT_ENDPOINT_PORT", 4665),
      if(role == :all, do: RuntimeConfig.port!("HUMAN_ENDPOINT_PORT", 4666))
    ]

    if port in other_ports, do: raise(ArgumentError, "listeners: conflicting_ports")

    origins =
      [
        RuntimeSecrets.read!("SECRET_HUB_MANAGEMENT_ORIGIN", required: false),
        RuntimeSecrets.read!("SECRET_HUB_MANAGEMENT_ALLOWED_ORIGINS", required: false),
        if(role == :all, do: RuntimeSecrets.read!("HUMAN_ENDPOINT_ORIGIN", required: false))
      ]
      |> Enum.reject(&is_nil/1)
      |> Enum.flat_map(&String.split(&1, ","))

    if Enum.any?(origins, &(hostname(&1) == hostname(origin))) do
      raise ArgumentError, "SECRET_HUB_OPERATOR_ORIGIN: independent_origin_required"
    end
  end

  defp hostname(%URI{host: host}), do: host |> String.downcase() |> String.trim_trailing(".")
  defp hostname(value), do: value |> String.trim() |> URI.parse() |> hostname()
end
