defmodule SecretHub.Core.OpenVPN do
  @moduledoc """
  Manages the fleet's existing OpenVPN PKI behind the private management boundary.
  Changes to revocation state and the corresponding Agent delivery version commit
  together. Re-enabling a client issues a fresh key and serial.
  """
  import Ecto.Query

  alias SecretHub.Core.{Audit, AuthorizationVersions, Repo, Secrets}
  alias SecretHub.Core.OpenVPN.PKI
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption
  alias SecretHub.Shared.Schemas.{OpenVPNAuthority, OpenVPNClient}
  alias X509.{CRL, Certificate, PrivateKey}

  @id "openvpn"

  def status do
    case Repo.get(OpenVPNAuthority, @id) do
      nil ->
        %{configured: false, server_name: nil, port: nil, clients: []}

      a ->
        now = DateTime.utc_now()

        %{
          configured: true,
          server_name: a.server_name,
          port: a.port,
          clients:
            Repo.all(
              from(c in OpenVPNClient,
                order_by: c.name,
                select: %{
                  name: c.name,
                  enabled: c.enabled,
                  passphrase_protected: c.passphrase_protected,
                  expired: c.expires_at <= ^now,
                  serial: c.serial,
                  expires_at: c.expires_at,
                  exportable: c.enabled and c.expires_at > ^now and not is_nil(c.encrypted_key)
                }
              )
            )
        }
    end
  end

  def owned_output?(secret_id) do
    Repo.exists?(from(a in OpenVPNAuthority, where: a.output_secret_id == ^secret_id))
  end

  def import_authority(attrs) when is_map(attrs) do
    with {:ok, input} <- PKI.authority(attrs),
         {:ok, clients} <- import_inventory(input, attrs) do
      Repo.transaction(fn ->
        AuthorizationVersions.lock_global()
        if Repo.get(OpenVPNAuthority, @id), do: Repo.rollback(:already_configured)
        master = master_key!()

        output =
          publish!(
            nil,
            %{
              "ca_certificate" => input.ca_certificate,
              "certificate" => input.server_certificate,
              "private_key" => input.server_private_key,
              "tls_crypt_key" => input.tls_crypt_key,
              "crl" => input.crl
            },
            master
          )

        encrypted_issuer = encrypt!(input.ca_private_key, master)

        Repo.insert!(%OpenVPNAuthority{
          id: @id,
          server_name: input.server_name,
          port: input.port,
          ca_certificate: input.ca_certificate,
          encrypted_issuer: encrypted_issuer,
          crl: input.crl,
          output_secret_id: output.id
        })

        audit!("openvpn.authority.imported", input.server_name)

        Enum.each(clients, fn client ->
          save_client!(%OpenVPNClient{name: client.name}, client, master)
          audit!("openvpn.client.imported", client.name, client.serial)
        end)

        :imported
      end)
    end
  end

  defp import_inventory(input, attrs) do
    ca = Certificate.from_pem!(input.ca_certificate)
    crl = CRL.from_pem!(input.crl)
    entries = Map.get(attrs, "clients", [])
    serials = Map.get(attrs, "revoked_serials", [])

    if is_list(entries) and PKI.covers_revocations?(crl, serials) do
      Enum.reduce_while(entries, {:ok, %{}}, fn
        %{"certificate" => cert} = entry, {:ok, clients} ->
          case PKI.client(cert, entry["private_key"], ca, crl, entry["password"]) do
            {:ok, client} when not is_map_key(clients, client.name) ->
              {:cont, {:ok, Map.put(clients, client.name, client)}}

            _ ->
              {:halt, {:error, :invalid_client}}
          end

        _, _ ->
          {:halt, {:error, :invalid_client}}
      end)
      |> case do
        {:ok, clients} -> {:ok, Map.values(clients)}
        error -> error
      end
    else
      {:error, :invalid_authority}
    end
  end

  def import_client(attrs) when is_map(attrs) do
    transact(fn a, master ->
      client =
        checked!(
          PKI.client(attrs["certificate"], attrs["private_key"], ca(a), crl(a), attrs["password"])
        )

      case Repo.get(OpenVPNClient, client.name) do
        nil ->
          save_client!(%OpenVPNClient{name: client.name}, client, master)

        %{serial: serial, encrypted_key: nil} = existing
        when serial == client.serial and is_binary(client.private_key) ->
          if existing.certificate != client.certificate, do: Repo.rollback(:already_exists)
          save_client!(existing, client, master)

        _ ->
          Repo.rollback(:already_exists)
      end

      audit!("openvpn.client.imported", client.name, client.serial)
      :imported
    end)
  end

  def issue_client(name, password \\ nil) do
    if PKI.valid_name?(name) do
      transact(fn a, master ->
        if Repo.get(OpenVPNClient, name), do: Repo.rollback(:already_exists)
        issue!(%OpenVPNClient{name: name}, a, master, "openvpn.client.issued", password)
      end)
    else
      {:error, :invalid_name}
    end
  end

  def disable_client(name) do
    transact(fn a, master ->
      client = client!(name)

      if client.enabled do
        next_crl =
          PKI.refresh_crl(
            crl(a),
            ca(a),
            issuer_key!(a, master),
            String.to_integer(client.serial, 16)
          )

        save_server!(a, Map.put(server!(a, master), "crl", next_crl), master)
        Repo.update!(Ecto.Changeset.change(client, enabled: false, encrypted_key: nil))
        audit!("openvpn.client.disabled", name, client.serial)
      end

      :disabled
    end)
  end

  def enable_client(name, password \\ nil) do
    transact(fn a, master ->
      client = client!(name)

      if client.enabled and DateTime.compare(client.expires_at, DateTime.utc_now()) == :gt do
        :enabled
      else
        issue!(client, a, master, "openvpn.client.enabled", password)
      end
    end)
  end

  def export_client(name) do
    transact(fn a, master ->
      client = client!(name)

      cond do
        !client.enabled ->
          Repo.rollback(:disabled)

        DateTime.compare(client.expires_at, DateTime.utc_now()) != :gt ->
          Repo.rollback(:expired)

        is_nil(client.encrypted_key) ->
          Repo.rollback(:no_private_key)

        true ->
          tls_key = Map.fetch!(server!(a, master), "tls_crypt_key")
          key = decrypt!(client.encrypted_key, master)
          audit!("openvpn.client.exported", name, client.serial)
          PKI.profile(a, client, key, tls_key)
      end
    end)
  end

  def reconcile do
    if Repo.exists?(OpenVPNAuthority) do
      transact(fn a, master ->
        bundle = server!(a, master)
        server = Certificate.from_pem!(bundle["certificate"])
        renew_leaf = due?(PKI.expiry(server), 30)
        renew_crl = due?(CRL.next_update(crl(a)), 7)

        if (renew_leaf or renew_crl) and
             DateTime.compare(PKI.expiry(ca(a)), DateTime.utc_now()) == :gt do
          signer = issuer_key!(a, master)

          updated =
            if renew_leaf and DateTime.compare(PKI.expiry(server), PKI.expiry(ca(a))) == :lt do
              {pem, key} = checked!(PKI.issue(a.server_name, ca(a), signer, :serverAuth))
              Map.merge(bundle, %{"certificate" => pem, "private_key" => key})
            else
              bundle
            end

          updated =
            if renew_crl and DateTime.compare(CRL.next_update(crl(a)), PKI.expiry(ca(a))) == :lt,
              do: Map.put(updated, "crl", PKI.refresh_crl(crl(a), ca(a), signer)),
              else: updated

          if updated != bundle do
            save_server!(a, updated, master)
            audit!("openvpn.server.refreshed", a.server_name)
          end
        end

        :ok
      end)
    else
      {:ok, :not_configured}
    end
  end

  defp due?(expiry, days),
    do: DateTime.compare(expiry, DateTime.add(DateTime.utc_now(), days, :day)) != :gt

  defp transact(fun) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()
      a = Repo.one(from(a in OpenVPNAuthority, where: a.id == @id, lock: "FOR UPDATE"))
      if is_nil(a), do: Repo.rollback(:not_configured)
      fun.(a, master_key!())
    end)
  end

  defp client!(name) do
    if !PKI.valid_name?(name), do: Repo.rollback(:invalid_name)
    Repo.get(OpenVPNClient, name) || Repo.rollback(:not_found)
  end

  defp issue!(record, a, master, event, password) do
    if !is_nil(password) and !(is_binary(password) and byte_size(password) <= 1024),
      do: Repo.rollback(:invalid_passphrase)

    protect = password not in [nil, ""]
    if record.passphrase_protected and !protect, do: Repo.rollback(:passphrase_required)
    {pem, key} = checked!(PKI.issue(record.name, ca(a), issuer_key!(a, master), :clientAuth))
    client = checked!(PKI.client(pem, key, ca(a), crl(a)))
    if !client.enabled, do: Repo.rollback(:serial_collision)

    client =
      if protect,
        do: %{
          client
          | private_key: PKI.protect_profile_key(key, password),
            passphrase_protected: true
        },
        else: client

    save_client!(record, client, master)
    audit!(event, record.name, client.serial)
    :enabled
  end

  defp save_client!(record, client, master) do
    fields =
      Map.take(client, [:serial, :certificate, :enabled, :expires_at, :passphrase_protected])

    encrypted = if client.enabled && client.private_key, do: encrypt!(client.private_key, master)

    record
    |> Ecto.Changeset.change(Map.put(fields, :encrypted_key, encrypted))
    |> Ecto.Changeset.unique_constraint(:serial)
    |> Repo.insert_or_update()
    |> checked!()
  end

  defp ca(a), do: Certificate.from_pem!(a.ca_certificate)
  defp crl(a), do: CRL.from_pem!(a.crl)

  defp issuer_key!(a, master),
    do: a.encrypted_issuer |> decrypt!(master) |> PrivateKey.from_pem!()

  defp server!(a, master) do
    secret = checked!(Secrets.get_secret(a.output_secret_id))

    secret.encrypted_data
    |> decrypt!(master)
    |> Jason.decode!()
    |> Map.fetch!("bundle")
    |> Jason.decode!()
  end

  defp save_server!(a, bundle, master) do
    publish!(a.output_secret_id, bundle, master)
    Repo.update!(Ecto.Changeset.change(a, crl: Map.fetch!(bundle, "crl")))
  end

  defp publish!(id, bundle, master) do
    # A host reference can select one string field. This keeps all four server
    # files and their signed CRL together through the existing credential API.
    encrypted = encrypt!(Jason.encode!(%{"bundle" => Jason.encode!(bundle)}), master)
    checked!(Secrets.write_openvpn_output_locked(id, encrypted))
  end

  defp audit!(event, name, serial \\ nil) do
    checked!(
      Audit.log_event(%{
        event_type: event,
        hash_version: 2,
        actor_type: "system",
        actor_id: "openvpn",
        access_granted: true,
        event_data: %{name: name, serial: serial}
      })
    )
  end

  defp encrypt!(value, key), do: checked!(Encryption.encrypt_to_blob(value, key))
  defp decrypt!(value, key), do: checked!(Encryption.decrypt_from_blob(value, key))

  defp master_key! do
    case SealState.get_master_key() do
      {:ok, key} -> key
      {:error, _} -> Repo.rollback(:vault_sealed)
    end
  catch
    :exit, _ -> Repo.rollback(:vault_unavailable)
  end

  defp checked!({:ok, value}), do: value
  defp checked!({:error, reason}) when is_atom(reason), do: Repo.rollback(reason)
  defp checked!({:error, _}), do: Repo.rollback(:operation_failed)
end
