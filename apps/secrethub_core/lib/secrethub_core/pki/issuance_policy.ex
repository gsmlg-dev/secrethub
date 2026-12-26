defmodule SecretHub.Core.PKI.IssuancePolicy do
  @moduledoc """
  Serializes business PKI signatures with offline-root activation, stop and CRL
  updates. Only the two explicitly legacy-compatible modes can call a fallback
  selector. The enrolled CA identity is fixed for the whole transaction.

  Public verification has a separate lifetime. Previously activated issuers can
  still validate a client after a rotation or an issuance stop, subject to their
  own chain and CRL checks.
  """

  import Ecto.Query

  alias SecretHub.Core.{AuthorizationVersions, Repo}
  alias SecretHub.Core.PKI.External
  alias SecretHub.Core.PKI.External.Policy
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption
  alias SecretHub.Shared.Schemas.Certificate

  @unavailable {:error, :external_issuer_unavailable}
  @disallowed {:error, :issuer_not_allowed}

  @doc """
  Execute one issuance operation. The callback receives nil for legacy selection
  or the exact registered intermediate. All insertions and signing must finish
  inside the callback or its enclosing transaction.
  """
  def with_issuer(purpose, requested_id, fun) when is_function(fun, 1) do
    with_policy(purpose, requested_id, fn
      nil -> fun.(nil)
      ca -> fun.(%{ca | private_key_encrypted: nil})
    end)
  end

  @doc false
  def with_signer(purpose, requested_id, fun) when is_function(fun, 2) do
    with_policy(purpose, requested_id, fn
      nil ->
        fun.(nil, nil)

      ca ->
        with {:ok, key} <- signing_key(ca) do
          fun.(%{ca | private_key_encrypted: nil}, key)
        end
    end)
  end

  defp with_policy(purpose, requested_id, fun) do
    operation = fn ->
      # Certificate mutation triggers take the authorization epoch write lock.
      # Acquire it before the policy row, matching the activation path.
      if purpose in [:app, :agent, :csr, :legacy_ca], do: AuthorizationVersions.lock_global()

      policy = Repo.one(from(p in Policy, where: p.id == 1, lock: "FOR SHARE"))

      with {:ok, issuer} <- select_issuer(policy, purpose, requested_id) do
        fun.(issuer)
      end
    end

    if Repo.in_transaction?(), do: operation.(), else: Repo.transact(operation)
  rescue
    _ in [DBConnection.ConnectionError, Postgrex.Error] -> @unavailable
  end

  defp select_issuer(%{version: 1, mode: mode, halted: false} = policy, _, _)
       when mode in ["legacy", "staging"] do
    if External.compatible?(policy), do: {:ok, nil}, else: @unavailable
  end

  defp select_issuer(%{mode: "external_required"}, :legacy_ca, _), do: @disallowed

  defp select_issuer(
         %{version: 1, mode: "external_required", halted: false} = policy,
         purpose,
         requested
       ) do
    with true <- External.configured?(policy),
         {:ok,
          %Certificate{
            cert_type: :intermediate_ca,
            revoked: false,
            metadata: %{"external_pki" => true}
          } = ca} <-
           External.active_issuer(policy) do
      if (purpose in [:csr, :renewal] or not is_nil(requested)) and requested != ca.id,
        do: @disallowed,
        else: {:ok, ca}
    else
      _ -> @unavailable
    end
  end

  defp select_issuer(_, _, _), do: @unavailable

  # Never open a user-selected or superseded key, or use the development fallback.
  defp signing_key(%Certificate{metadata: %{"external_pki" => true}} = ca) do
    with {:ok, master} <- SealState.get_master_key(),
         {:ok, pem} <- Encryption.decrypt_from_blob(ca.private_key_encrypted, master),
         {:ok, key} <- X509.PrivateKey.from_pem(pem),
         {:ok, cert} <- X509.Certificate.from_pem(ca.certificate_pem),
         true <- X509.PublicKey.derive(key) == X509.Certificate.public_key(cert) do
      {:ok, key}
    else
      _ -> @unavailable
    end
  rescue
    _ -> @unavailable
  catch
    :exit, _ -> @unavailable
  end

  @doc "Cap a leaf at the end of the externally signed intermediate's validity."
  def validity(%Certificate{metadata: %{"external_pki" => true}} = ca, days)
      when is_integer(days) and days > 0 do
    now = DateTime.utc_now(:second)
    requested = DateTime.add(now, days, :day)
    expires = if DateTime.before?(requested, ca.valid_until), do: requested, else: ca.valid_until
    X509.Certificate.Validity.new(now, expires)
  end

  def validity(_ca, days), do: days

  @doc "Validate a leaf against its original issuer, including a superseded external issuer."
  def trusted_leaf?(%Certificate{issuer_id: nil}), do: true

  def trusted_leaf?(%Certificate{issuer_id: id}) do
    case Repo.one(from(c in Certificate, where: c.id == ^id, select: {c.metadata})) do
      {%{"external_pki" => true}} -> External.trusted_issuer?(id)
      {_legacy} -> true
      nil -> false
    end
  end

  @doc "Only registered, valid intermediates may expose an external verification chain."
  def trusted_ca?(%Certificate{metadata: %{"external_pki" => true}} = ca),
    do: ca.cert_type == :intermediate_ca and External.trusted_issuer?(ca.id)

  def trusted_ca?(_), do: true

  @doc "Scope the legacy UI's selector. The actual signature always repeats the locked check."
  def signing_candidates(candidates) do
    case with_issuer(:lookup, nil, &{:ok, &1}) do
      {:ok, nil} -> Enum.reject(candidates, &(&1.metadata["external_pki"] == true))
      {:ok, ca} -> Enum.filter(candidates, &(&1.id == ca.id))
      _ -> []
    end
  end
end
