defmodule SecretHub.Core.Operator.SSH do
  @moduledoc "Read SSH identity effects and execute exactly the reviewed lifecycle change."
  alias SecretHub.Core.{Repo, SSH}

  @sections ~w(requests access)

  def list(section, after_id, limit)
      when section in @sections and is_integer(limit) and limit in 1..21 do
    if is_nil(after_id) or uuid?(after_id) do
      Repo.transaction(fn -> SSH.operator_rows(section, {:page, after_id, limit}, false) end)
    else
      {:error, :invalid_request}
    end
  end

  def list(_, _, _), do: {:error, :invalid_request}

  def fetch(section, id, lock?) when section in @sections and is_boolean(lock?) do
    cond do
      not uuid?(id) ->
        {:error, :not_found}

      lock? and not Repo.in_transaction?() ->
        {:error, :conflict}

      true ->
        case Repo.transaction(fn -> SSH.operator_rows(section, {:one, id}, lock?) end) do
          {:ok, [row]} -> {:ok, row}
          {:ok, []} -> {:error, :not_found}
          error -> error
        end
    end
  end

  def fetch(_, _, _), do: {:error, :not_found}

  # The caller owns the transaction, including device authorization, operation
  # receipt and audit. It runs the returned notification only after commit.
  def apply_action(action, id, nil, actor_id, binding)
      when action in ["ssh.approve", "ssh.retire"] and is_binary(actor_id) and actor_id != "" do
    if uuid?(id) and Repo.in_transaction?() do
      SSH.apply_operator_identity(action, id, actor_id, binding)
    else
      {:error, :conflict}
    end
  end

  def apply_action(_, _, _, _, _), do: {:error, :conflict}

  defp uuid?(value) when is_binary(value) and byte_size(value) == 36,
    do: Ecto.UUID.cast(value) == {:ok, value}

  defp uuid?(_), do: false
end
