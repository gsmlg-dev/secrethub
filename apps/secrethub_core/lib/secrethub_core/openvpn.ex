defmodule SecretHub.Core.OpenVPN do
  @moduledoc """
  Manages a dedicated OpenVPN PKI behind the private management boundary.
  Changes to revocation state and the corresponding Agent delivery version commit
  together. Re-enabling a client issues a fresh key and serial.
  """
  import Ecto.Query

  alias SecretHub.Core.{Audit, AuthorizationVersions, Repo, Secrets}
  alias SecretHub.Core.OpenVPN.PKI
  alias SecretHub.Core.PKI.Events
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption
  alias SecretHub.Shared.Schemas.Certificate, as: CertificateSchema
  alias SecretHub.Shared.Schemas.{OpenVPNAuthority, OpenVPNClient}
  alias X509.{Certificate, CRL, PrivateKey}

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
          ca_fingerprint: CertificateSchema.fingerprint_from_pem(a.ca_certificate),
          crl_next_update: CRL.next_update(crl(a)),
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

  def configured_endpoint, do: Application.get_env(:secrethub_core, :openvpn_endpoint)

  def initialize(name, port) do
    cond do
      !PKI.valid_endpoint?(name, port) ->
        {:error, :invalid_endpoint}

      configured_endpoint() not in [nil, %{server_name: name, port: port}] ->
        {:error, :endpoint_mismatch}

      true ->
        create_authority(&initialize!(name, port, &1))
    end
  end

  defp initialize!(name, port, master) do
    input = checked!(PKI.generate(name, port))
    save_authority!(input, master)
    certificate_event!(:ca_initialized, input.ca_certificate, :root_ca)
    certificate_event!(:certificate_issued, input.server_certificate, :server)
    crl_event!(input.crl)
    audit!("openvpn.authority.initialized", name)
    :initialized
  end

  def import_authority(attrs) when is_map(attrs) do
    with :ok <- allow_import(),
         {:ok, input} <- PKI.authority(attrs),
         {:ok, clients} <- import_inventory(input, attrs) do
      create_authority(fn master ->
        save_authority!(input, master)
        audit!("openvpn.authority.imported", input.server_name)

        Enum.each(clients, fn client ->
          save_client!(%OpenVPNClient{name: client.name}, client, master)
          audit!("openvpn.client.imported", client.name, client.serial)
        end)

        :imported
      end)
    end
  end

  defp allow_import, do: if(configured_endpoint(), do: {:error, :import_disabled}, else: :ok)

  defp create_authority(fun) do
    with_locked_authority(fn
      nil -> fun.(master_key!())
      _ -> Repo.rollback(:already_configured)
    end)
  end

  defp save_authority!(input, master) do
    bundle = %{
      "ca_certificate" => input.ca_certificate,
      "certificate" => input.server_certificate,
      "private_key" => input.server_private_key,
      "tls_crypt_key" => input.tls_crypt_key,
      "crl" => input.crl
    }

    output = publish!(nil, bundle, master)

    Repo.insert!(%OpenVPNAuthority{
      id: @id,
      server_name: input.server_name,
      port: input.port,
      ca_certificate: input.ca_certificate,
      encrypted_issuer: encrypt!(input.ca_private_key, master),
      crl: input.crl,
      output_secret_id: output.id
    })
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
    with :ok <- allow_import(), do: do_import_client(attrs)
  end

  defp do_import_client(attrs) do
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

        event!(:certificate_revoked, %{serial: client.serial, reason: :cessationOfOperation})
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
    endpoint = configured_endpoint()

    with_locked_authority(fn
      nil when is_nil(endpoint) ->
        :not_configured

      nil ->
        initialize!(endpoint.server_name, endpoint.port, master_key!())

      a ->
        if endpoint && (endpoint.server_name != a.server_name || endpoint.port != a.port),
          do: Repo.rollback(:endpoint_mismatch)

        refresh!(a, master_key!())
    end)
  end

  defp refresh!(a, master) do
    bundle = server!(a, master)
    server = Certificate.from_pem!(bundle["certificate"])
    issuer = ca(a)
    list = crl(a)
    ca_expiry = PKI.expiry(issuer)
    renew_leaf = renewal_due?(PKI.expiry(server), 30, ca_expiry)
    renew_crl = renewal_due?(CRL.next_update(list), 7, ca_expiry)

    if (renew_leaf or renew_crl) and DateTime.compare(ca_expiry, DateTime.utc_now()) == :gt do
      signer = issuer_key!(a, master)

      updated =
        if renew_leaf do
          {pem, key} = checked!(PKI.issue(a.server_name, issuer, signer, :serverAuth))
          serial = certificate_event!(:certificate_issued, pem, :server)
          event!(:certificate_renewed, %{serial: serial, old_serial: serial(server)})
          Map.merge(bundle, %{"certificate" => pem, "private_key" => key})
        else
          bundle
        end

      updated =
        if renew_crl,
          do: Map.put(updated, "crl", PKI.refresh_crl(list, issuer, signer)),
          else: updated

      save_server!(a, updated, master)
      audit!("openvpn.server.refreshed", a.server_name)
    end

    :ok
  end

  defp renewal_due?(expiry, days, ca_expiry),
    do:
      DateTime.compare(expiry, ca_expiry) == :lt and
        DateTime.compare(expiry, DateTime.add(DateTime.utc_now(), days, :day)) != :gt

  defp transact(fun) do
    with_locked_authority(fn
      nil -> Repo.rollback(:not_configured)
      a -> fun.(a, master_key!())
    end)
  end

  # Lock before checking for a missing authority. A scheduled bootstrap and a
  # management request can both arrive immediately after the Vault is unsealed.
  defp with_locked_authority(fun) do
    Repo.transaction(fn ->
      AuthorizationVersions.lock_global()
      fun.(Repo.one(from(a in OpenVPNAuthority, where: a.id == @id, lock: "FOR UPDATE")))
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
    certificate_event!(:certificate_issued, pem, :client)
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
    crl = Map.fetch!(bundle, "crl")
    if crl != a.crl, do: crl_event!(crl)
    Repo.update!(Ecto.Changeset.change(a, crl: crl))
  end

  defp publish!(id, bundle, master) do
    # A host reference can select one string field. This keeps all four server
    # files and their signed CRL together through the existing credential API.
    encrypted = encrypt!(Jason.encode!(%{"bundle" => Jason.encode!(bundle)}), master)
    checked!(Secrets.write_openvpn_output_locked(id, encrypted))
  end

  defp serial(cert), do: Integer.to_string(Certificate.serial(cert), 16)

  defp certificate_event!(event, pem, type) do
    cert = Certificate.from_pem!(pem)
    {:Validity, start, expire} = Certificate.validity(cert)
    serial = serial(cert)

    event!(event, %{
      serial: serial,
      certificate_type: type,
      subject: X509.RDNSequence.to_string(Certificate.subject(cert)),
      fingerprint: CertificateSchema.fingerprint_from_pem(pem),
      not_before: X509.DateTime.to_datetime(start),
      not_after: X509.DateTime.to_datetime(expire)
    })

    serial
  end

  defp crl_event!(pem) do
    crl = CRL.from_pem!(pem)

    event!(:crl_generated, %{
      this_update: CRL.this_update(crl),
      next_update: CRL.next_update(crl),
      revoked_count: length(CRL.list(crl))
    })
  end

  defp event!(type, metadata),
    do: checked!(Events.append(type, metadata, ca_id: @id, actor: @id))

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
