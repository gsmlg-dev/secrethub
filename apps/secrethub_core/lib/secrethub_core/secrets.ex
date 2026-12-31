defmodule SecretHub.Core.Secrets do
  @moduledoc """
  Core service for secret management operations.

  Provides CRUD operations for secrets with encryption, policy-based access control,
  and rotation scheduling.

  ## Secret Types

  - **Static Secrets**: Long-lived credentials stored and encrypted
  - **Dynamic Secrets**: Temporary credentials generated on-demand

  ## Encryption

  All secret values are encrypted using AES-256-GCM before storage.
  The master key is obtained from the SealState (vault must be unsealed).
  """

  require Logger
  import Ecto.Query

  alias Ecto.Multi
  alias SecretHub.Core.{Audit, Policies, Repo}
  alias SecretHub.Core.PKI.ManagedCertificates
  alias SecretHub.Core.Secrets.ValueFormat
  alias SecretHub.Core.Vault.SealState
  alias SecretHub.Shared.Crypto.Encryption
  alias SecretHub.Shared.HostCredentials
  alias SecretHub.Shared.Schemas.{Policy, Secret, SecretRotator, SecretVersion}

  @manual_rotator_slug "manual-web-ui"

  @default_rotators [
    %{
      id: "00000000-0000-0000-0000-000000000001",
      slug: "built-in",
      name: "Built-in Rotator",
      description: "SecretHub managed rotation workflow.",
      rotator_type: :built_in
    },
    %{
      id: "00000000-0000-0000-0000-000000000002",
      slug: "agent",
      name: "Agent Rotator",
      description: "Rotation requested and completed by a connected SecretHub agent.",
      rotator_type: :agent
    },
    %{
      id: "00000000-0000-0000-0000-000000000003",
      slug: "api",
      name: "API Rotator",
      description: "Rotation performed through the SecretHub API.",
      rotator_type: :api
    },
    %{
      id: "00000000-0000-0000-0000-000000000004",
      slug: @manual_rotator_slug,
      name: "Manual Web UI",
      description: "Manual secret updates from the admin web UI.",
      rotator_type: :manual
    }
  ]

  @doc """
  Ensures the built-in rotator resources exist.
  """
  def ensure_default_rotators do
    Enum.each(@default_rotators, fn attrs ->
      %SecretRotator{id: attrs.id}
      |> SecretRotator.changeset(attrs)
      |> Repo.insert(
        on_conflict: {:replace, [:name, :description, :rotator_type, :enabled, :updated_at]},
        conflict_target: :slug
      )
    end)

    :ok
  end

  @doc """
  Lists all enabled secret rotators.
  """
  def list_rotators do
    ensure_default_rotators()

    from(r in SecretRotator,
      where: r.enabled == true and is_nil(r.secret_id),
      order_by: [asc: r.name]
    )
    |> Repo.all()
  end

  @doc """
  Lists per-secret rotators used to configure and execute secret rotation.
  """
  def list_secret_rotators(opts \\ []) do
    query =
      from(r in SecretRotator,
        where: not is_nil(r.secret_id),
        preload: [:secret, :engine_configuration],
        order_by: [desc: r.inserted_at]
      )

    query =
      if Keyword.get(opts, :enabled_only, false) do
        where(query, [r], r.enabled == true)
      else
        query
      end

    Repo.all(query)
  end

  def get_secret_rotator(rotator_id) do
    case Repo.get(SecretRotator, rotator_id) do
      nil -> {:error, :not_found}
      rotator -> {:ok, Repo.preload(rotator, [:secret, :engine_configuration])}
    end
  end

  def update_secret_rotator(%SecretRotator{} = rotator, attrs) do
    rotator
    |> SecretRotator.changeset(attrs)
    |> Repo.update()
  end

  def get_rotator(rotator_id), do: Repo.get(SecretRotator, rotator_id)

  def get_rotator_by_slug(slug) when is_binary(slug) do
    ensure_default_rotators()
    Repo.get_by(SecretRotator, slug: slug)
  end

  def rotator_id_for_slug(slug) do
    case get_rotator_by_slug(slug) do
      nil -> {:error, :rotator_not_found}
      rotator -> {:ok, rotator.id}
    end
  end

  @doc """
  Create a new static secret with encryption.

  ## Parameters

  - `attrs` - Map containing secret attributes including:
    - `name` - Display name for the secret
    - `secret_path` - Path in reverse domain notation
    - `secret_data` - Map of key-value pairs to encrypt
    - `description` - Optional description
    - `rotation_enabled` - Enable automatic rotation
    - `rotation_period_hours` - Hours between rotations

  ## Examples

      iex> create_secret(%{
        name: "Production DB Password",
        secret_path: "prod.db.postgres.password",
        secret_data: %{"username" => "admin", "password" => "secret123"},
        description: "Main database credentials"
      })
      {:ok, %Secret{}}
  """
  def create_secret(attrs) do
    attrs = normalize_secret_attrs(attrs, :create)

    secret_data =
      if attrs["value_format"], do: attrs["secret_data"], else: attrs["secret_data"] || %{}

    with {:ok, master_key} <- SealState.get_master_key(),
         {:ok, rotator_template} <- ensure_rotator_template(attrs, @manual_rotator_slug),
         :ok <- ValueFormat.validate(secret_data, attrs["value_format"]),
         {:ok, encrypted_data} <- encrypt_secret_data(secret_data, master_key) do
      attrs = Map.put(attrs, "encrypted_data", encrypted_data)

      Multi.new()
      |> Multi.insert(
        :secret,
        Secret.changeset(
          %Secret{},
          Map.drop(attrs, ["rotator_id", "secret_data", "field_operations", "value"])
        )
      )
      |> Multi.insert(:rotator, fn %{secret: secret} ->
        secret
        |> default_rotator_attrs(rotator_template)
        |> then(&SecretRotator.changeset(%SecretRotator{}, &1))
      end)
      |> Multi.update(:secret_with_rotator, fn %{secret: secret, rotator: rotator} ->
        Secret.changeset(secret, %{"rotator_id" => rotator.id})
      end)
      |> Repo.transaction()
      |> case do
        {:ok, %{secret_with_rotator: secret}} ->
          Logger.info("Secret created", secret_id: secret.id, secret_path: secret.secret_path)

          agent_id = Map.get(attrs, "created_by") || Map.get(attrs, :created_by)

          Audit.log_event(%{
            event_type: "secret.created",
            actor_type: "agent",
            actor_id: agent_id,
            agent_id: agent_id,
            secret_id: secret.id,
            secret_type: to_string(secret.secret_type),
            access_granted: true,
            event_data: %{
              secret_path: secret.secret_path
            }
          })

          {:ok, secret}

        {:error, _step, reason, _changes} ->
          {:error, reason}
      end
    else
      {:error, reason} ->
        Logger.error("Failed to create secret")
        {:error, reason}
    end
  end

  @doc """
  Update an existing secret with version tracking.

  Archives the current version before updating.

  ## Parameters

  - `secret_id` - UUID of the secret to update
  - `attrs` - Map of attributes to update
  - `opts` - Optional keyword list:
    - `:created_by` - Actor performing the update (default: "system")
    - `:change_description` - Description of the change (default: "Secret updated")

  ## Examples

      iex> update_secret(secret_id, %{"secret_data" => %{"password" => "new_pass"}},
             created_by: "admin@example.com",
             change_description: "Password rotation")
      {:ok, %Secret{version: 2}}
  """
  def update_secret(secret_id, attrs, opts \\ []) do
    Repo.transaction(fn ->
      SecretHub.Core.AuthorizationVersions.lock_global()

      case update_secret_locked(secret_id, attrs, opts) do
        {:ok, result} -> result
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp update_secret_locked(secret_id, attrs, opts) do
    with :ok <- mutable_output(secret_id),
         do: update_unmanaged_secret_locked(secret_id, attrs, opts)
  end

  defp update_unmanaged_secret_locked(secret_id, attrs, opts) do
    created_by = Keyword.get(opts, :created_by, "system")
    change_description = Keyword.get(opts, :change_description, "Secret updated")
    attrs = normalize_secret_attrs(attrs, :update)

    case Repo.one(from(s in Secret, where: s.id == ^secret_id, lock: "FOR UPDATE")) do
      nil ->
        {:error, "Secret not found"}

      secret ->
        with {:ok, rotator_id} <- resolve_rotator_for_update(secret, attrs, opts),
             {:ok, master_key} <- SealState.get_master_key(),
             {:ok, prepared_attrs} <- prepare_value_update(secret, attrs, master_key, opts),
             {:ok, encrypted_attrs} <- maybe_encrypt_secret_data(prepared_attrs, master_key) do
          encrypted_attrs = put_rotator_id(encrypted_attrs, rotator_id)

          Multi.new()
          |> Multi.run(:archive_version, fn repo, _changes ->
            archive_current_version(repo, secret, created_by, change_description)
          end)
          |> Multi.update(:secret, fn %{archive_version: _version} ->
            attrs_with_version =
              encrypted_attrs
              |> Map.put("version", secret.version + 1)
              |> Map.put("version_count", secret.version_count + 1)
              |> Map.put("last_version_at", DateTime.utc_now() |> DateTime.truncate(:second))
              |> Map.put("last_rotated_at", DateTime.utc_now() |> DateTime.truncate(:second))

            Secret.changeset(
              secret,
              Map.drop(attrs_with_version, ["secret_data", "field_operations", "value"])
            )
          end)
          |> Repo.transaction()
          |> case do
            {:ok, %{secret: updated_secret}} ->
              Logger.info("Secret updated with version tracking",
                secret_id: secret_id,
                new_version: updated_secret.version,
                rotator_id: rotator_id
              )

              Audit.log_event(%{
                event_type: "secret.updated",
                actor_type: determine_actor_type(created_by),
                actor_id: created_by,
                secret_id: updated_secret.id,
                secret_version: updated_secret.version,
                secret_type: to_string(updated_secret.secret_type),
                access_granted: true,
                event_data: %{
                  secret_path: updated_secret.secret_path,
                  rotator_id: rotator_id,
                  change_description: change_description
                }
              })

              {:ok, updated_secret}

            {:error, _step, reason, _changes} ->
              Logger.error("Failed to update secret", secret_id: secret_id)

              {:error, reason}
          end
        end
    end
  end

  @doc """
  Delete a secret.
  """
  def delete_secret(secret_id) do
    Repo.transaction(fn ->
      SecretHub.Core.AuthorizationVersions.lock_global()

      case delete_secret_locked(secret_id) do
        {:ok, result} -> result
        {:error, reason} -> Repo.rollback(reason)
      end
    end)
  end

  defp delete_secret_locked(secret_id) do
    with :ok <- mutable_output(secret_id) do
      case Repo.get(Secret, secret_id) do
        nil ->
          {:error, "Secret not found"}

        secret ->
          Repo.delete(secret)
      end
    end
  end

  defp mutable_output(secret_id) do
    cond do
      ManagedCertificates.owned_output?(secret_id) -> {:error, :managed_certificate_output}
      SecretHub.Core.OpenVPN.owned_output?(secret_id) -> {:error, :managed_openvpn_output}
      true -> :ok
    end
  end

  @doc """
  Get a secret by ID.
  """
  def get_secret(secret_id) do
    case Repo.get(Secret, secret_id) do
      nil -> {:error, "Secret not found"}
      secret -> {:ok, secret}
    end
  end

  @doc """
  List all secrets with optional filtering.
  """
  def list_secrets(filters \\ %{}) do
    query = from(s in Secret, preload: [:policies, :rotator])

    query =
      Enum.reduce(filters, query, fn
        {:secret_type, type}, q ->
          where(q, [s], s.secret_type == ^type)

        {:engine_type, engine}, q ->
          where(q, [s], s.engine_type == ^engine)

        {:rotator_id, rotator_id}, q ->
          where(q, [s], s.rotator_id == ^rotator_id)

        {:search, term}, q ->
          search_term = "%#{term}%"

          where(
            q,
            [s],
            ilike(s.name, ^search_term) or
              ilike(s.secret_path, ^search_term) or
              ilike(s.description, ^search_term)
          )

        _, q ->
          q
      end)

    Repo.all(query)
  end

  @doc """
  Get secret statistics.
  """
  def get_secret_stats do
    %{
      total: Repo.aggregate(Secret, :count, :id),
      static: Repo.aggregate(from(s in Secret, where: s.secret_type == :static), :count, :id),
      dynamic: Repo.aggregate(from(s in Secret, where: s.secret_type == :dynamic), :count, :id),
      always_alive: Repo.aggregate(from(s in Secret, where: s.ttl_seconds == 0), :count, :id)
    }
  end

  @doc """
  Get a secret by path.
  """
  @spec get_secret_by_path(String.t()) :: {:ok, Secret.t()} | {:error, term()}
  def get_secret_by_path(secret_path) do
    case Repo.get_by(Secret, secret_path: secret_path) do
      nil -> {:error, "Secret not found"}
      secret -> {:ok, secret}
    end
  end

  @doc """
  Read a secret by path and return decrypted data.

  Unlike `get_secret_for_entity/3`, this does not evaluate policies.
  Use when policy has already been checked (e.g., in controllers).
  """
  @spec read_decrypted(String.t()) :: {:ok, map(), Secret.t()} | {:error, term()}
  def read_decrypted(secret_path) do
    with {:ok, secret} <- get_secret_by_path(secret_path),
         :ok <- ManagedCertificates.check_delivery(secret.id, secret.version) do
      decrypt_current(secret)
    end
  end

  @doc false
  def read_credential_source(%Secret{} = source) do
    with {:ok, secret} <- ManagedCertificates.fetch_credential_source(source),
         do: decrypt_current(secret)
  end

  defp decrypt_current(secret) do
    with {:ok, master_key} <- SealState.get_master_key(),
         {:ok, decrypted_data} <- decrypt_secret_data(secret.encrypted_data, master_key) do
      {:ok, decrypted_data, secret}
    end
  end

  @doc """
  Retrieve and decrypt a secret for an entity with policy evaluation.

  ## Parameters

  - `entity_id` - ID of the requesting entity (agent, app)
  - `secret_path` - Path of the secret to retrieve
  - `context` - Additional context for policy evaluation (IP, TTL, etc.)

  ## Returns

  - `{:ok, secret_data}` - Decrypted secret data
  - `{:error, reason}` - Access denied or error

  ## Examples

      iex> get_secret_for_entity("agent-001", "prod.db.postgres.password", %{})
      {:ok, %{"username" => "admin", "password" => "secret123"}}
  """
  @spec get_secret_for_entity(String.t(), String.t(), map()) ::
          {:ok, map()} | {:error, term()}
  def get_secret_for_entity(entity_id, secret_path, context \\ %{}) do
    start_time = System.monotonic_time(:millisecond)

    with {:ok, policy} <- authorize_entity_read(entity_id, secret_path, context),
         {:ok, secret} <- get_secret_by_path(secret_path),
         :ok <- ManagedCertificates.check_delivery(secret.id, secret.version),
         {:ok, master_key} <- SealState.get_master_key(),
         {:ok, decrypted_data} <- decrypt_secret_data(secret.encrypted_data, master_key) do
      response_time = System.monotonic_time(:millisecond) - start_time

      Logger.info("Secret accessed",
        entity_id: entity_id,
        secret_path: secret_path
      )

      # Log successful access to audit log
      Audit.log_event(%{
        event_type: "secret.accessed",
        actor_type: determine_actor_type(entity_id),
        actor_id: entity_id,
        secret_id: secret.id,
        secret_version: 1,
        secret_type: to_string(secret.secret_type),
        access_granted: true,
        policy_matched: policy.name,
        source_ip: Map.get(context, :ip_address),
        hostname: Map.get(context, :hostname),
        kubernetes_namespace: Map.get(context, :k8s_namespace),
        kubernetes_pod: Map.get(context, :k8s_pod),
        response_time_ms: response_time,
        correlation_id: Map.get(context, :correlation_id),
        event_data: %{
          secret_path: secret_path,
          ttl_seconds: secret_ttl_seconds(secret)
        }
      })

      {:ok, decrypted_data}
    else
      {:error, reason} = error ->
        response_time = System.monotonic_time(:millisecond) - start_time

        Logger.warning("Secret access denied",
          entity_id: entity_id,
          secret_path: secret_path,
          reason: inspect(reason)
        )

        # Log access denial to audit log
        Audit.log_event(%{
          event_type: "secret.access_denied",
          actor_type: determine_actor_type(entity_id),
          actor_id: entity_id,
          access_granted: false,
          denial_reason: inspect(reason),
          source_ip: Map.get(context, :ip_address),
          hostname: Map.get(context, :hostname),
          response_time_ms: response_time,
          correlation_id: Map.get(context, :correlation_id),
          event_data: %{
            secret_path: secret_path,
            reason: inspect(reason)
          }
        })

        error
    end
  end

  # Keep legacy reads inside the same namespace boundary as typed static
  # reads and record the rejection through the normal denial audit above.
  defp authorize_entity_read(entity_id, path, context) do
    if HostCredentials.reserved_path?(path),
      do: {:error, :permission_denied},
      else: Policies.evaluate_access(entity_id, path, "read", context)
  end

  @doc """
  Bind a policy to a secret.
  """
  @spec bind_policy_to_secret(binary(), binary()) :: {:ok, Secret.t()} | {:error, term()}
  def bind_policy_to_secret(secret_id, policy_id) do
    with {:ok, secret} <- get_secret(secret_id),
         {:ok, policy} <- Policies.get_policy(policy_id) do
      # Use Ecto's many_to_many association
      secret = Repo.preload(secret, :policies)
      policies = Enum.uniq_by([policy | secret.policies], & &1.id)

      secret
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.put_assoc(:policies, policies)
      |> Repo.update()
    end
  end

  @doc """
  Replaces all access policies assigned to a secret.
  """
  def set_secret_policies(secret_id, policy_ids) when is_list(policy_ids) do
    with {:ok, secret} <- get_secret(secret_id) do
      ids = Enum.reject(policy_ids, &blank?/1)

      policies =
        from(p in Policy, where: p.id in ^ids)
        |> Repo.all()

      secret
      |> Repo.preload(:policies)
      |> Ecto.Changeset.change()
      |> Ecto.Changeset.put_assoc(:policies, policies)
      |> Repo.update()
    end
  end

  ## Private Functions

  defp normalize_secret_attrs(attrs, mode) do
    attrs
    |> stringify_keys()
    |> put_default("secret_type", "static")
    |> put_default("engine_type", "static")
    |> put_default("ttl_seconds", 0)
    |> normalize_secret_value(mode)
  end

  defp stringify_keys(attrs) when is_map(attrs) do
    Map.new(attrs, fn {key, value} -> {to_string(key), value} end)
  end

  defp put_default(attrs, key, default) do
    case Map.get(attrs, key) do
      nil -> Map.put(attrs, key, default)
      "" -> Map.put(attrs, key, default)
      _value -> attrs
    end
  end

  defp normalize_secret_value(attrs, :create) do
    cond do
      Map.has_key?(attrs, "secret_data") ->
        attrs

      Map.has_key?(attrs, "value") ->
        value = if attrs["value_format"] == "text", do: attrs["value"], else: attrs["value"] || ""
        Map.put(attrs, "secret_data", %{"value" => value})

      true ->
        attrs
    end
  end

  defp normalize_secret_value(attrs, :update) do
    cond do
      Map.has_key?(attrs, "secret_data") ->
        attrs

      (attrs["value_format"] == "text" and Map.has_key?(attrs, "value")) or
          not blank?(Map.get(attrs, "value")) ->
        Map.put(attrs, "secret_data", %{"value" => Map.get(attrs, "value")})

      true ->
        Map.delete(attrs, "value")
    end
  end

  defp ensure_rotator_template(attrs, default_slug) do
    case Map.get(attrs, "rotator_id") do
      rotator_id when not is_nil(rotator_id) and rotator_id != "" ->
        case get_rotator(rotator_id) do
          nil -> {:error, :rotator_not_found}
          rotator -> {:ok, rotator}
        end

      _ ->
        attrs
        |> Map.get("rotator_slug", default_slug)
        |> get_rotator_by_slug()
        |> case do
          nil -> {:error, :rotator_not_found}
          rotator -> {:ok, rotator}
        end
    end
  end

  defp default_rotator_attrs(secret, %SecretRotator{} = template) do
    %{
      "slug" => "#{template.slug}-#{secret.id}",
      "name" => template.name,
      "description" => template.description,
      "rotator_type" => template.rotator_type,
      "config" => template.config || %{},
      "enabled" => true,
      "secret_id" => secret.id,
      "trigger_mode" => "manual",
      "schedule_cron" => secret.rotation_schedule,
      "grace_period_seconds" => 300,
      "metadata" => %{}
    }
  end

  defp resolve_rotator_for_update(secret, attrs, opts) do
    cond do
      not blank?(Keyword.get(opts, :via_rotator_id)) ->
        apply_rotator_template(secret, Keyword.fetch!(opts, :via_rotator_id))

      not blank?(Keyword.get(opts, :rotator_id)) ->
        apply_rotator_template(secret, Keyword.fetch!(opts, :rotator_id))

      not blank?(Keyword.get(opts, :via_rotator_slug)) ->
        with {:ok, rotator_id} <- rotator_id_for_slug(Keyword.fetch!(opts, :via_rotator_slug)) do
          apply_rotator_template(secret, rotator_id)
        end

      not blank?(Map.get(attrs, "rotator_id")) ->
        apply_rotator_template(secret, Map.fetch!(attrs, "rotator_id"))

      not blank?(Map.get(attrs, "rotator_slug")) ->
        with {:ok, rotator_id} <- rotator_id_for_slug(Map.fetch!(attrs, "rotator_slug")) do
          apply_rotator_template(secret, rotator_id)
        end

      not blank?(secret.rotator_id) ->
        {:ok, secret.rotator_id}

      true ->
        {:error, :rotator_required}
    end
  end

  defp apply_rotator_template(secret, rotator_id) do
    case get_rotator(rotator_id) do
      nil ->
        {:error, :rotator_not_found}

      %SecretRotator{secret_id: secret_id} when secret_id == secret.id ->
        {:ok, rotator_id}

      %SecretRotator{secret_id: nil} = template ->
        upsert_secret_rotator_from_template(secret, template)

      %SecretRotator{} ->
        {:error, :rotator_not_available}
    end
  end

  defp upsert_secret_rotator_from_template(secret, template) do
    attrs = default_rotator_attrs(secret, template)

    rotator =
      from(r in SecretRotator, where: r.secret_id == ^secret.id)
      |> Repo.one()

    case rotator do
      nil ->
        %SecretRotator{}
        |> SecretRotator.changeset(attrs)
        |> Repo.insert()

      %SecretRotator{} = rotator ->
        rotator
        |> SecretRotator.changeset(Map.delete(attrs, "slug"))
        |> Repo.update()
    end
    |> case do
      {:ok, rotator} -> {:ok, rotator.id}
      {:error, reason} -> {:error, reason}
    end
  end

  defp put_rotator_id(attrs, rotator_id) do
    Map.put(attrs, "rotator_id", rotator_id)
  end

  defp prepare_value_update(secret, attrs, master_key, opts) do
    format = Map.get(attrs, "value_format", secret.value_format)
    replacement? = Map.has_key?(attrs, "secret_data") or Map.has_key?(attrs, "encrypted_data")

    with :ok <- validate_format_update(secret.value_format, format, replacement?, opts) do
      if Map.has_key?(attrs, "field_operations"),
        do: prepare_field_update(secret, attrs, format, master_key, opts, replacement?),
        else: prepare_payload_update(secret, attrs, format, master_key)
    end
  end

  defp validate_format_update(current_format, format, replacement?, opts) do
    cond do
      format not in [nil, "text", "structured"] ->
        {:error, :invalid_value_format}

      is_nil(format) and not is_nil(current_format) and
          not Keyword.get(opts, :restore_value_format, false) ->
        {:error, :invalid_value_format}

      not is_nil(current_format) and format != current_format and not replacement? ->
        {:error, :format_change_requires_replacement}

      true ->
        :ok
    end
  end

  defp prepare_payload_update(secret, attrs, format, master_key) do
    cond do
      Map.has_key?(attrs, "secret_data") ->
        with :ok <- ValueFormat.validate(attrs["secret_data"], format), do: {:ok, attrs}

      Map.has_key?(attrs, "encrypted_data") ->
        with {:ok, data} <- decrypt_secret_data(attrs["encrypted_data"], master_key),
             :ok <- ValueFormat.validate(data, format),
             do: {:ok, attrs}

      format != secret.value_format ->
        with {:ok, data} <- decrypt_secret_data(secret.encrypted_data, master_key),
             :ok <- ValueFormat.validate(data, format),
             do: {:ok, attrs}

      true ->
        {:ok, attrs}
    end
  end

  defp prepare_field_update(secret, attrs, format, master_key, opts, replacement?) do
    expected = Keyword.get(opts, :expected_version)

    cond do
      is_nil(expected) ->
        {:error, :expected_version_required}

      expected != secret.version ->
        {:error, :stale_version}

      format != "structured" or replacement? ->
        {:error, :invalid_field_operations}

      true ->
        with {:ok, data} <- decrypt_secret_data(secret.encrypted_data, master_key),
             {:ok, final} <- ValueFormat.apply_field_operations(data, attrs["field_operations"]),
             :ok <- ValueFormat.validate(final, format) do
          {:ok, put_changed_data(attrs, data, final)}
        end
    end
  end

  defp put_changed_data(attrs, original, final) when original == final, do: attrs
  defp put_changed_data(attrs, _original, final), do: Map.put(attrs, "secret_data", final)

  @doc "Return field names and JSON kinds without exposing stored values."
  def field_descriptors(secret_id) do
    with {:ok, secret} <- get_secret(secret_id),
         :ok <- ManagedCertificates.check_delivery(secret.id, secret.version),
         {:ok, master_key} <- SealState.get_master_key(),
         {:ok, data} <- decrypt_secret_data(secret.encrypted_data, master_key),
         :ok <- ValueFormat.validate(data, "structured") do
      {:ok, %{version: secret.version, fields: ValueFormat.descriptors(data)}}
    end
  end

  defp maybe_encrypt_secret_data(attrs, master_key) do
    case Map.fetch(attrs, "secret_data") do
      :error ->
        {:ok, attrs}

      {:ok, secret_data} ->
        with {:ok, encrypted} <- encrypt_secret_data(secret_data, master_key) do
          {:ok, Map.put(attrs, "encrypted_data", encrypted)}
        end
    end
  end

  defp encrypt_secret_data(data, master_key) when is_map(data) do
    # Serialize the secret data to JSON
    json_data = Jason.encode!(data)

    # Encrypt using the master key (use encrypt_to_blob for compatibility with decrypt_from_blob)
    Encryption.encrypt_to_blob(json_data, master_key)
  rescue
    _ ->
      {:error, "Encryption failed"}
  end

  defp encrypt_secret_data(_data, _master_key), do: {:error, "Secret data must be a map"}

  defp decrypt_secret_data(encrypted_blob, master_key) when is_binary(encrypted_blob) do
    with {:ok, json_data} <- Encryption.decrypt_from_blob(encrypted_blob, master_key),
         {:ok, data} <- Jason.decode(json_data) do
      {:ok, data}
    else
      {:error, _} ->
        {:error, "Decryption failed"}
    end
  end

  defp decrypt_secret_data(nil, _master_key) do
    {:ok, %{}}
  end

  defp determine_actor_type(entity_id) when is_binary(entity_id) do
    cond do
      String.starts_with?(entity_id, "agent-") -> "agent"
      String.starts_with?(entity_id, "app-") -> "app"
      String.starts_with?(entity_id, "admin-") -> "admin"
      true -> "unknown"
    end
  end

  defp determine_actor_type(_entity_id), do: "unknown"

  defp secret_ttl_seconds(%{ttl_seconds: seconds}) when is_integer(seconds), do: seconds
  defp secret_ttl_seconds(%{ttl_hours: hours}) when is_integer(hours), do: hours * 3600
  defp secret_ttl_seconds(_secret), do: 0

  defp blank?(nil), do: true
  defp blank?(""), do: true
  defp blank?(value) when is_binary(value), do: String.trim(value) == ""
  defp blank?(_value), do: false

  ## Version Management Functions

  # Archives the current version of a secret before updating.
  # This function is called automatically by `update_secret/3`.
  defp archive_current_version(repo, secret, created_by, change_description) do
    version =
      SecretVersion.from_secret(secret, created_by, change_description)
      |> SecretVersion.changeset(%{})

    repo.insert(version)
  end

  @doc false
  def write_managed_output_locked(resource, encrypted_data) do
    unless Repo.in_transaction?(), do: raise(ArgumentError, "caller-owned transaction required")
    Repo.query!("SELECT set_config('secrethub.acme_publication', 'on', true)")

    write_pki_output(
      resource.output_secret_id,
      encrypted_data,
      "acme",
      "ACME " <> resource.slug,
      "pki.acme." <> resource.slug
    )
  end

  @doc false
  def write_openvpn_output_locked(secret_id, encrypted_data) do
    unless Repo.in_transaction?(), do: raise(ArgumentError, "caller-owned transaction required")
    Repo.query!("SELECT set_config('secrethub.openvpn_publication', 'on', true)")
    write_pki_output(secret_id, encrypted_data, "openvpn", "OpenVPN server", "pki.openvpn.server")
  end

  defp write_pki_output(secret_id, encrypted_data, publisher, name, path) do
    if secret_id do
      secret =
        Repo.one!(from(s in Secret, where: s.id == ^secret_id, lock: "FOR UPDATE"))

      with {:ok, _} <-
             archive_current_version(Repo, secret, publisher, "Managed certificate publication") do
        secret
        |> Ecto.Changeset.change(
          encrypted_data: encrypted_data,
          value_format: "structured",
          version: secret.version + 1,
          version_count: secret.version_count + 1,
          last_version_at: DateTime.utc_now() |> DateTime.truncate(:second),
          status: "active"
        )
        |> Repo.update()
      end
    else
      attrs = %{
        "name" => name,
        "secret_path" => path,
        "secret_type" => "static",
        "engine_type" => "static",
        "encrypted_data" => encrypted_data,
        "value_format" => "structured",
        "rotation_enabled" => false,
        "ttl_seconds" => 0
      }

      with {:ok, template} <- ensure_rotator_template(attrs, @manual_rotator_slug),
           {:ok, secret} <- Repo.insert(Secret.changeset(%Secret{}, attrs)),
           {:ok, rotator} <-
             Repo.insert(
               SecretRotator.changeset(%SecretRotator{}, default_rotator_attrs(secret, template))
             ),
           do: Repo.update(Secret.changeset(secret, %{"rotator_id" => rotator.id}))
    end
  end

  @doc "Resolve current or historical material without substituting a newer generation."
  def read_exact_material(secret_id, number) do
    with {:ok, data, _format} <- read_exact_material_with_format(secret_id, number),
         do: {:ok, data}
  end

  @doc "Read the selected version with the format belonging to its ciphertext."
  def read_exact_material_with_format(secret_id, number) do
    with {:ok, secret} <- get_secret(secret_id),
         :ok <- current_openvpn_bundle(secret, number),
         :ok <- ManagedCertificates.check_delivery(secret_id, number),
         {encrypted, format} when is_binary(encrypted) <-
           if(secret.version == number,
             do: {secret.encrypted_data, secret.value_format},
             else:
               Repo.one(
                 from(v in SecretVersion,
                   where: v.secret_id == ^secret_id and v.version_number == ^number,
                   select: {v.encrypted_data, v.value_format}
                 )
               )
           ),
         {:ok, master_key} <- SealState.get_master_key(),
         {:ok, data} <- decrypt_secret_data(encrypted, master_key) do
      {:ok, data, format}
    else
      nil -> {:error, :version_not_found}
      error -> error
    end
  end

  defp current_openvpn_bundle(%{version: number}, number), do: :ok

  defp current_openvpn_bundle(secret, _number) do
    if SecretHub.Core.OpenVPN.owned_output?(secret.id),
      do: {:error, :obsolete_openvpn_bundle},
      else: :ok
  end

  @doc """
  Lists all versions of a secret, ordered by version number (newest first).
  """
  def list_secret_versions(secret_id, opts \\ []) do
    limit = Keyword.get(opts, :limit, 50)

    from(v in SecretVersion,
      where: v.secret_id == ^secret_id,
      order_by: [desc: v.version_number],
      limit: ^limit
    )
    |> Repo.all()
  end

  @doc """
  Gets a specific version of a secret.
  """
  def get_secret_version(secret_id, version_number) do
    case Repo.get_by(SecretVersion, secret_id: secret_id, version_number: version_number) do
      nil -> {:error, "Version not found"}
      version -> {:ok, version}
    end
  end

  @doc """
  Rollback a secret to a previous version.

  Creates a new version (doesn't actually restore the old version number).
  This maintains a complete audit trail of all changes.

  ## Examples

      iex> rollback_secret(secret_id, 5, created_by: "admin@example.com")
      {:ok, %Secret{version: 7}}  # New version created with v5's data
  """
  def rollback_secret(secret_id, target_version_number, opts \\ []) do
    created_by = Keyword.get(opts, :created_by, "system")

    with {:ok, _secret} <- get_secret(secret_id),
         {:ok, target_version} <- get_secret_version(secret_id, target_version_number) do
      # Update with the old version's data
      attrs = %{
        "encrypted_data" => target_version.encrypted_data,
        "value_format" => target_version.value_format,
        "metadata" => target_version.metadata,
        "description" => target_version.description
      }

      change_description = "Rolled back to version #{target_version_number}"

      update_secret(secret_id, attrs,
        created_by: created_by,
        change_description: change_description,
        restore_value_format: true
      )
    end
  end

  @doc """
  Compares two versions of a secret.

  Returns a map with:
  - `:version_numbers` - tuple of {old, new} version numbers
  - `:changed_at` - timestamps of each version
  - `:metadata_diff` - differences in metadata
  - `:data_size_diff` - difference in encrypted data size
  """
  def compare_versions(secret_id, version_a, version_b) do
    with {:ok, v_a} <- get_secret_version(secret_id, version_a),
         {:ok, v_b} <- get_secret_version(secret_id, version_b) do
      comparison = %{
        version_numbers: {v_a.version_number, v_b.version_number},
        value_format: {v_a.value_format, v_b.value_format},
        changed_at: {v_a.archived_at, v_b.archived_at},
        metadata_diff: compare_maps(v_a.metadata || %{}, v_b.metadata || %{}),
        data_size_diff: SecretVersion.data_size(v_b) - SecretVersion.data_size(v_a),
        created_by: {v_a.created_by, v_b.created_by},
        change_descriptions: {v_a.change_description, v_b.change_description}
      }

      {:ok, comparison}
    end
  end

  @doc """
  Deletes old versions based on retention policy.

  ## Options

  - `:keep_versions` - Number of most recent versions to keep (default: 10)
  - `:keep_days` - Keep versions newer than this many days (default: 90)
  """
  def prune_old_versions(secret_id, opts \\ []) do
    keep_versions = Keyword.get(opts, :keep_versions, 10)
    keep_days = Keyword.get(opts, :keep_days, 90)

    cutoff_date =
      DateTime.add(
        DateTime.utc_now() |> DateTime.truncate(:second),
        -keep_days * 24 * 3600,
        :second
      )

    # Get all versions for this secret
    versions = list_secret_versions(secret_id, limit: 1000)

    # Determine which versions to delete
    {keep, delete} =
      versions
      |> Enum.with_index()
      |> Enum.split_with(fn {version, index} ->
        # Keep recent versions (by index)
        # Keep versions newer than cutoff
        index < keep_versions ||
          DateTime.compare(version.archived_at, cutoff_date) == :gt ||
          ManagedCertificates.retained_material?(
            secret_id,
            version.version_number
          )
      end)

    # Delete old versions
    delete_ids = Enum.map(delete, fn {v, _idx} -> v.id end)

    {count, _} =
      from(v in SecretVersion, where: v.id in ^delete_ids)
      |> Repo.delete_all()

    Logger.info("Pruned old versions",
      secret_id: secret_id,
      deleted_count: count,
      kept_count: length(keep)
    )

    {:ok, %{deleted: count, kept: length(keep)}}
  end

  defp compare_maps(map_a, map_b) do
    all_keys = (Map.keys(map_a) ++ Map.keys(map_b)) |> Enum.uniq()

    Enum.reduce(all_keys, %{added: [], removed: [], changed: []}, fn key, acc ->
      cond do
        not Map.has_key?(map_a, key) ->
          %{acc | added: [{key, Map.get(map_b, key)} | acc.added]}

        not Map.has_key?(map_b, key) ->
          %{acc | removed: [{key, Map.get(map_a, key)} | acc.removed]}

        Map.get(map_a, key) != Map.get(map_b, key) ->
          %{acc | changed: [{key, {Map.get(map_a, key), Map.get(map_b, key)}} | acc.changed]}

        true ->
          acc
      end
    end)
  end
end
