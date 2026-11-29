defmodule SecretHub.Core.Agents.CertificateRenewal do
  @moduledoc """
  Stages replacement Agent certificates and activates them on a trusted runtime join.
  """

  import Ecto.Query

  alias SecretHub.Core.{Audit, Repo}
  alias SecretHub.Core.PKI.{CSR, Issuer}
  alias SecretHub.Shared.Schemas.{Agent, AgentEnrollment, Certificate}

  @max_csr_bytes 16_384
  @min_rsa_modulus Integer.pow(2, 2_047)
  @max_rsa_modulus Integer.pow(2, 4_096) - 1
  @curves [
    {1, 2, 840, 10_045, 3, 1, 7},
    {1, 3, 132, 0, 34},
    {1, 3, 132, 0, 35}
  ]

  @doc "Issues or replays a replacement certificate for the authenticated current leaf."
  def issue(agent_id, certificate_id, csr_pem)
      when is_binary(csr_pem) and byte_size(csr_pem) <= @max_csr_bytes do
    with {:ok, csr} <- parse_csr(csr_pem) do
      Repo.transaction(fn -> issue_transaction(agent_id, certificate_id, csr) end)
    end
  end

  def issue(_agent_id, _certificate_id, _csr_pem), do: {:error, :invalid_csr}

  defp issue_transaction(agent_id, certificate_id, csr) do
    with {:ok, %Agent{status: status} = agent} <- lock_agent(agent_id),
         true <- status in [:active, :trusted_connected],
         {:ok, previous, enrollment} <- current_binding(agent, certificate_id),
         key <- X509.CSR.public_key(csr),
         :ok <- verify_new_key(key, previous, enrollment),
         {:ok, certificate} <- issue_or_replay(previous, enrollment, csr, key) do
      certificate
    else
      false -> Repo.rollback(:runtime_not_authorized)
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  @doc "Activates a staged leaf inside the transaction that admits its mTLS runtime join."
  def activate_for_join(agent_id, certificate_id) do
    unless Repo.in_transaction?(), do: raise(ArgumentError, "caller-owned transaction required")

    with {:ok, agent} <- lock_agent(agent_id) do
      if agent.certificate_id == certificate_id do
        :ok
      else
        activate_replacement(agent, certificate_id)
      end
    end
  end

  defp activate_replacement(%Agent{status: status} = agent, certificate_id)
       when status in [:active, :trusted_connected, :disconnected] do
    with {:ok, previous, enrollment} <- current_binding(agent, agent.certificate_id),
         %Certificate{} = replacement <- lock_certificate(certificate_id),
         :ok <- verify_replacement(replacement, previous, enrollment),
         {:ok, _agent} <-
           agent |> Ecto.Changeset.change(certificate_id: replacement.id) |> Repo.update(),
         {:ok, _revoked} <-
           previous
           |> Certificate.revoke_changeset("superseded by Agent renewal")
           |> Repo.update(),
         {:ok, _audit} <- audit("activated", previous, replacement) do
      :ok
    else
      nil -> {:error, :runtime_not_authorized}
      {:error, reason} -> {:error, reason}
    end
  end

  defp activate_replacement(_agent, _certificate_id), do: {:error, :runtime_not_authorized}

  defp current_binding(%Agent{certificate_id: id} = agent, id) when is_binary(id) do
    with %Certificate{entity_id: agent_id, enrollment_id: enrollment_id} = previous <-
           lock_certificate(id),
         true <- agent_id == agent.agent_id and is_binary(enrollment_id),
         true <- agent.metadata["current_enrollment_id"] == enrollment_id,
         :ok <- verify_valid_leaf(previous),
         %AgentEnrollment{agent_id: ^agent_id} = enrollment <-
           Repo.get(AgentEnrollment, enrollment_id),
         true <- previous.ssh_host_key_fingerprint == enrollment.ssh_host_key_fingerprint,
         true <- agent.ssh_host_key_fingerprint == enrollment.ssh_host_key_fingerprint do
      {:ok, previous, enrollment}
    else
      _ -> {:error, :runtime_not_authorized}
    end
  end

  defp current_binding(_agent, _certificate_id), do: {:error, :runtime_not_authorized}

  defp issue_or_replay(previous, enrollment, csr, key) do
    case pending_replacement(previous) do
      nil ->
        with {:ok, issued} <- Issuer.issue_agent_certificate_from_csr(enrollment, csr, previous),
             {:ok, _audit} <- audit("issued", previous, issued) do
          {:ok, issued}
        end

      %Certificate{} = replacement ->
        replay(replacement, previous, enrollment, key)
    end
  end

  defp pending_replacement(previous) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    Repo.one(
      from(c in Certificate,
        where:
          c.entity_id == ^previous.entity_id and
            c.cert_type == :agent_client and
            c.revoked == false and
            c.valid_until > ^now and
            fragment("?->>'replaces_certificate_id' = ?", c.metadata, ^previous.id),
        lock: "FOR UPDATE"
      )
    )
  end

  defp replay(replacement, previous, enrollment, key) do
    with :ok <- verify_replacement(replacement, previous, enrollment),
         true <- public_key(replacement) == key do
      {:ok, replacement}
    else
      false -> {:error, :renewal_pending}
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_replacement(replacement, previous, enrollment) do
    if replacement.metadata["replaces_certificate_id"] == previous.id and
         replacement.entity_id == previous.entity_id and
         replacement.enrollment_id == enrollment.id and
         replacement.issuer_id == previous.issuer_id and
         replacement.ssh_host_key_fingerprint == enrollment.ssh_host_key_fingerprint do
      verify_valid_leaf(replacement)
    else
      {:error, :runtime_not_authorized}
    end
  end

  defp verify_valid_leaf(%Certificate{cert_type: :agent_client, revoked: false} = certificate) do
    now = DateTime.utc_now()

    if DateTime.compare(certificate.valid_from, now) != :gt and
         DateTime.compare(certificate.valid_until, now) == :gt do
      :ok
    else
      {:error, :runtime_not_authorized}
    end
  end

  defp verify_valid_leaf(_certificate), do: {:error, :runtime_not_authorized}

  defp lock_agent(agent_id) do
    case Repo.one(from(a in Agent, where: a.agent_id == ^agent_id, lock: "FOR UPDATE")) do
      nil -> {:error, :runtime_not_authorized}
      %Agent{} = agent -> {:ok, agent}
    end
  end

  defp lock_certificate(certificate_id) do
    Repo.one(from(c in Certificate, where: c.id == ^certificate_id, lock: "FOR UPDATE"))
  end

  defp parse_csr(pem) do
    with {:ok, csr} <- CSR.parse(pem),
         true <- supported_key?(X509.CSR.public_key(csr)) do
      {:ok, csr}
    else
      _ -> {:error, :invalid_csr}
    end
  end

  defp supported_key?({:RSAPublicKey, modulus, _exponent}),
    do: modulus in @min_rsa_modulus..@max_rsa_modulus

  defp supported_key?({{:ECPoint, _}, {:namedCurve, curve}}), do: curve in @curves
  defp supported_key?(_key), do: false

  defp verify_new_key(key, previous, enrollment) do
    if key == public_key(previous) or
         CSR.ssh_fingerprint(key) == enrollment.ssh_host_key_fingerprint,
       do: {:error, :invalid_csr},
       else: :ok
  end

  defp public_key(certificate) do
    certificate.certificate_pem |> X509.Certificate.from_pem!() |> X509.Certificate.public_key()
  end

  defp audit(phase, previous, replacement) do
    Audit.log_event(%{
      event_type: "auth.agent_certificate_renewal_" <> phase,
      actor_type: "agent",
      actor_id: previous.entity_id,
      access_granted: true,
      event_data: %{
        previous_certificate_id: previous.id,
        replacement_certificate_id: replacement.id
      }
    })
  end
end
