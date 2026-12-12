defmodule AshVault.Changes.Encrypt do
  @moduledoc """
  Encrypts one action argument and writes its ciphertext to the backing attribute.

  The `before_action` hook reads the argument created by the transformer. Omit
  the argument on a partial update to keep the existing ciphertext.

  The hook refreshes `source_context` from `changeset.context` so it sees any
  changes made with `Ash.Changeset.set_context/2` after `for_create` or `for_update`.

  ## Atomic path

  `atomic/3` returns `{:atomic, changeset, attributes}`. The three-element form
  lets us remove plaintext from the changeset's `:arguments` and `:params` and
  write the ciphertext and any lookup token together.
  """

  use Ash.Resource.Change

  @doc false
  @impl Ash.Resource.Change
  def change(changeset, opts, context) do
    Ash.Changeset.before_action(changeset, fn changeset ->
      field = opts[:field]

      case Ash.Changeset.fetch_argument(changeset, field) do
        {:ok, value} ->
          AshVault.encrypt_and_set(
            changeset,
            field,
            value,
            build_context(changeset, field, context)
          )

        :error ->
          changeset
      end
      |> validate_upsert(field)
    end)
  end

  # Ash expands call-site overrides after the DSL transformer runs. Some data
  # layers also replace explicitly listed columns when the argument is absent.
  defp validate_upsert(
         %{action_type: :create, context: %{private: %{upsert_fields: fields}}} = changeset,
         field
       )
       when is_list(fields) do
    config = AshVault.Info.encrypted_field(changeset.resource, field)
    encrypted = AshVault.encrypted_field_name(AshVault.Info.stored_as(config))
    lookup = if config.searchable?, do: AshVault.lookup_field_name(field)
    source = if is_nil(changeset.attributes[encrypted]), do: config.backfill_from
    columns = Enum.reject([encrypted, lookup, source], &is_nil/1)

    if Enum.any?(columns, &(&1 in fields)) and not Enum.all?(columns, &(&1 in fields)) do
      Ash.Changeset.add_error(
        changeset,
        Ash.Error.Changes.InvalidArgument.exception(
          field: field,
          message: "upsert_fields must include all or none of #{inspect(columns)}"
        )
      )
    else
      changeset
    end
  end

  defp validate_upsert(changeset, _field), do: changeset

  @doc false
  @impl Ash.Resource.Change
  def atomic(changeset, opts, context) do
    field = opts[:field]

    case Ash.Changeset.fetch_argument(changeset, field) do
      {:ok, value} ->
        ctx = build_context(changeset, field, context)

        case AshVault.write_attributes(changeset.resource, field, value, ctx) do
          {:ok, attributes} ->
            {:atomic, AshVault.scrub_plaintext(changeset, field), attributes}

          {:error, error} ->
            {:error, error}
        end

      :error ->
        {:ok, changeset}
    end
  end

  defp build_context(changeset, field, context) do
    AshVault.Context.Builder.from_changeset(changeset, field, %{
      context
      | source_context: changeset.context
    })
  end
end
