defmodule SecretHub.Core.Operator.Push.Provider.Credentials do
  @moduledoc false
  alias SecretHub.Core.Operator.Push.Provider.Transport

  @prefix "SECRET_HUB_OPERATOR_"
  @oauth "https://oauth2.googleapis.com/token"
  @scope "https://www.googleapis.com/auth/firebase.messaging"

  # Keep only checked file references and public routing configuration in
  # application env. No private key material or signing assertions there.
  def load!(read) do
    %{
      "ios" => platform(read, :apns, ~w(ENVIRONMENT TEAM_ID KEY_ID KEY_FILE)),
      "android" => platform(read, :fcm, ~w(ENVIRONMENT SERVICE_ACCOUNT_FILE))
    }
    |> Map.reject(fn {_, value} -> is_nil(value) end)
  end

  defp platform(read, mode, fields) do
    prefix = @prefix <> String.upcase(Atom.to_string(mode)) <> "_"
    values = Map.new(fields, &{&1, read.(prefix <> &1)})

    unless Enum.all?(values, fn {_, v} -> is_nil(v) end) do
      validate!(mode, values)
    end
  end

  defp validate!(mode, %{"ENVIRONMENT" => environment} = values) do
    true = environment in ["sandbox", "production"]
    settings = config!(mode, values)
    Map.merge(settings, %{mode: mode, environment: environment})
  rescue
    _ -> raise ArgumentError, "operator push: invalid #{mode} settings or credential file"
  catch
    _, _ -> raise ArgumentError, "operator push: invalid #{mode} settings or credential file"
  end

  defp config!(:apns, settings) do
    team = settings["TEAM_ID"]
    kid = settings["KEY_ID"]
    true = Regex.match?(~r/\A[A-Z0-9]{10}\z/, team)
    true = Regex.match?(~r/\A[A-Z0-9]{10}\z/, kid)
    file = settings["KEY_FILE"]
    apns_key!(file)
    %{file: file, team: team, kid: kid}
  end

  defp config!(:fcm, settings) do
    file = settings["SERVICE_ACCOUNT_FILE"]
    {%{"project_id" => project, "client_email" => email}, _} = account!(file)
    %{file: file, project: project, email: email}
  end

  defp read!(file) do
    true = Path.type(file) == :absolute
    false = String.starts_with?(Path.expand(file), "/nix/store/")
    {:ok, %{type: :regular, size: size}} = File.stat(file)
    true = size in 1..16_384
    contents = File.read!(file)
    true = byte_size(contents) == size
    contents
  end

  defp apns_key!(file) do
    private = file |> read!() |> X509.PrivateKey.from_pem!()
    {:ECPrivateKey, _, _, {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}, _, _} = private
    private
  end

  defp account!(file) do
    account = file |> read!() |> Jason.decode!()

    %{
      "type" => "service_account",
      "project_id" => project,
      "client_email" => email,
      "private_key_id" => kid,
      "private_key" => pem,
      "token_uri" => @oauth
    } = account

    true = Regex.match?(~r/\A[a-z][a-z0-9-]{4,28}[a-z0-9]\z/, project)
    true = Regex.match?(~r/\A[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.gserviceaccount\.com\z/, email)
    true = Regex.match?(~r/\A[0-9a-f]{40}\z/, kid)
    key = X509.PrivateKey.from_pem!(pem)
    {:RSAPrivateKey, _, modulus, _, _, _, _, _, _, _, _} = key
    true = byte_size(:binary.encode_unsigned(modulus)) >= 256
    {account, key}
  end

  def issue(config, now) do
    grant(config, now)
  rescue
    _ -> :permanent
  catch
    _, _ -> :permanent
  end

  defp grant(%{mode: :apns, team: team, kid: kid, file: file}, now) do
    jwt = sign(apns_key!(file), %{"alg" => "ES256", "kid" => kid}, %{"iss" => team, "iat" => now})
    {:ok, jwt, 2400}
  end

  defp grant(%{mode: :fcm, project: project, email: email} = config, now) do
    {%{"project_id" => ^project, "client_email" => ^email} = account, key} = account!(config.file)
    header = %{"alg" => "RS256", "typ" => "JWT", "kid" => account["private_key_id"]}

    claims = %{
      "iss" => email,
      "scope" => @scope,
      "aud" => @oauth,
      "iat" => now,
      "exp" => now + 3600
    }

    body =
      URI.encode_query(%{
        "grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion" => sign(key, header, claims)
      })

    headers = [{"content-type", "application/x-www-form-urlencoded"}]

    case Transport.post(config, "oauth2.googleapis.com", "/token", headers, body) do
      {:ok, 200, _, %{"access_token" => bearer, "expires_in" => ttl, "token_type" => "Bearer"}}
      when is_binary(bearer) and is_integer(ttl) and ttl > 0 ->
        true = Regex.match?(~r/\A[!-~]{1,8192}\z/, bearer)
        {:ok, bearer, max(min(ttl, 3600) - 60, 0)}

      {:ok, code, wait, _} ->
        Transport.failure(code, wait)

      :retry ->
        :retry
    end
  end

  defp sign(private, header, claims) do
    {_, jwt} =
      private
      |> JOSE.JWK.from_key()
      |> JOSE.JWS.sign(Jason.encode!(claims), header)
      |> JOSE.JWS.compact()

    jwt
  end
end
