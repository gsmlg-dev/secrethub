defmodule SecretHub.Core.OpenVPN.Reconciler do
  @moduledoc "Initializes declared OpenVPN trust and renews the server certificate and signed CRL."
  use Styx.Worker, queue: :openvpn, max_attempts: 3

  @impl true
  def perform(_job) do
    case SecretHub.Core.OpenVPN.reconcile() do
      {:ok, _} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end
end
