defmodule SecretHub.Core.Operator.Push.Provider do
  @moduledoc """
  Minimal alerts for managed devices. No caller-controlled text or callback
  URLs. Never propagate remote response bodies, endpoint tokens or request
  headers into a worker result, exception or telemetry event.
  """
  alias __MODULE__.{Cache, Credentials, Transport}

  @app_id "app.gsmlg.secrethub"
  @alert %{title: "SecretHub", body: "Open SecretHub to review pending requests."}
  @event ~r/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/
  @token ~r/\A(?:[0-9a-f]{2}){16,256}\z/
  @registration ~r/\A[!-~]{16,4096}\z/

  def load!(read \\ &System.get_env/1), do: Credentials.load!(read)

  # Cache.get may block on OAuth. Only resolve and decrypt an endpoint once
  # credentials are ready, immediately before submitting the alert.
  def send_notification(config, token, event_id) when is_binary(token),
    do: send_notification(config, fn -> {:ok, token} end, event_id)

  def send_notification(config, resolve, event_id)
      when is_function(resolve, 0) and is_binary(event_id) do
    if Regex.match?(@event, event_id), do: send_alert(config, resolve, event_id), else: :permanent
  rescue
    _ -> :retry
  catch
    _, _ -> :retry
  end

  def send_notification(_, _, _), do: :permanent

  defp send_alert(%{mode: :capture, pid: pid}, resolve, id) when is_pid(pid) do
    with {:ok, _} <- resolve.() do
      send(pid, {:operator_push, id})
      :ok
    end
  end

  defp send_alert(%{mode: :apns} = config, resolve, id) do
    with {:ok, bearer} <- Cache.get(config),
         {:ok, token} <- resolve.(),
         true <- Regex.match?(@token, token) do
      host =
        case config.environment do
          "production" -> "api.push.apple.com"
          "sandbox" -> "api.sandbox.push.apple.com"
        end

      headers = [
        {"authorization", "bearer " <> bearer},
        {"apns-topic", @app_id},
        {"apns-push-type", "alert"},
        {"apns-id", id},
        {"apns-priority", "10"},
        {"apns-expiration", "0"}
      ]

      body = %{aps: %{alert: @alert}, event_id: id}
      notify(config, host, "/3/device/" <> token, headers, body)
    else
      false -> :invalid_token
      failure -> failure
    end
  end

  defp send_alert(%{mode: :fcm} = config, resolve, id) do
    with {:ok, bearer} <- Cache.get(config),
         {:ok, token} <- resolve.(),
         true <- Regex.match?(@registration, token) do
      path = "/v1/projects/" <> config.project <> "/messages:send"
      headers = [{"authorization", "Bearer " <> bearer}]

      body = %{
        message: %{
          token: token,
          notification: @alert,
          data: %{event_id: id},
          android: %{
            restricted_package_name: @app_id,
            ttl: "0s",
            notification: %{channel_id: "secrethub_approvals"}
          }
        }
      }

      notify(config, "fcm.googleapis.com", path, headers, body)
    else
      false -> :invalid_token
      failure -> failure
    end
  end

  defp send_alert(_, _, _), do: :paused

  defp notify(config, host, path, headers, body) do
    headers = [{"content-type", "application/json"} | headers]

    case Transport.post(config, host, path, headers, Jason.encode!(body)) do
      {:ok, 200, _, _} -> :ok
      {:ok, status, wait, result} -> classify(config, status, wait, result)
      :retry -> :retry
    end
  end

  defp classify(%{mode: :apns} = config, status, wait, body) do
    case {status, body["reason"]} do
      {400, "BadDeviceToken"} -> :invalid_token
      {410, "Unregistered"} -> :invalid_token
      {400, "IdleTimeout"} -> :retry
      {403, "ExpiredProviderToken"} -> Cache.expire(config)
      {429, "TooManyProviderTokenUpdates"} -> {:retry, max(wait, 1200)}
      {429, _} -> {:retry, max(wait, 60)}
      {code, _} when code in 500..599 -> {:retry, max(wait, 900)}
      _ -> :permanent
    end
  end

  defp classify(%{mode: :fcm} = config, status, wait, body) do
    case {status, fcm_error(body)} do
      {404, "UNREGISTERED"} -> :invalid_token
      {401, nil} -> Cache.expire(config)
      _ -> Transport.failure(status, wait)
    end
  end

  defp fcm_error(%{"error" => %{"details" => details}}) when is_list(details) do
    Enum.find_value(details, fn
      %{"@type" => "type.googleapis.com/google.firebase.fcm.v1.FcmError", "errorCode" => code} ->
        code

      _ ->
        nil
    end)
  end

  defp fcm_error(_), do: nil
end
