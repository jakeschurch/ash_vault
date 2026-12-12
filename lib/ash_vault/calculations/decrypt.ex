defmodule AshVault.Calculations.Decrypt do
  @moduledoc """
  Decrypts the `encrypted_<field>` attribute back into a value of the original type.

  The calculation requests the backing attribute in `load/3`. Ash selects it even
  when `public?: false` and tracks it in `query.context[:private][:depended_on_fields]`.
  Unless the caller selected that attribute, Ash removes it from the result.

  ## Errors are values

  Return `{:error, error}` so Ash can wrap a failed decryption in `Ash.Error.Invalid`.
  For example, after erasure the caller can find `AshVault.Errors.KeyDestroyed`
  in the error list. Returning `:unknown` would ask the data layer for a value
  it only has as ciphertext or nil.

  ## Field policies

  If a policy hides the backing attribute, pass `%Ash.ForbiddenField{}` through
  without attempting decryption.
  """

  use Ash.Resource.Calculation

  @doc false
  @impl Ash.Resource.Calculation
  def load(_query, opts, _context), do: [opts[:field]]

  @doc false
  @impl Ash.Resource.Calculation
  def calculate([], _opts, _context), do: {:ok, []}

  def calculate([%resource{} | _] = records, opts, context) do
    ctx = AshVault.Context.Builder.from_calculation(resource, opts[:plain_field], context)

    policy_context =
      ctx.ash_context
      |> Map.put(:resource, resource)
      |> Map.put(:field, opts[:plain_field])

    if decrypt_allowed?(opts[:decrypt_for], context, policy_context) do
      calculation = Ash.Resource.Info.calculation(resource, opts[:plain_field])
      vault = AshVault.Info.vault!(resource, ctx.ash_context)
      encrypted_field = opts[:field]

      records
      |> Enum.reduce_while({:ok, []}, fn record, {:ok, acc} ->
        case decrypt(Map.get(record, encrypted_field), vault, ctx, calculation) do
          {:ok, value} -> {:cont, {:ok, [value | acc]}}
          {:error, error} -> {:halt, {:error, error}}
        end
      end)
      |> case do
        {:ok, acc} -> {:ok, Enum.reverse(acc)}
        error -> error
      end
    else
      {:ok, Enum.map(records, fn _ -> forbidden(opts[:plain_field]) end)}
    end
  end

  # `decrypt_for:` on a field without `legacy:`: everyone it does not admit gets the
  # field redacted, never decrypted. An unauthorized internal read (`authorize?: false`)
  # is admitted, as Ash admits it everywhere else.
  defp decrypt_allowed?(nil, _context, _policy_context), do: true

  defp decrypt_allowed?(decrypt_for, context, policy_context) do
    Map.get(context, :authorize?) == false or
      AshVault.DecryptFor.allowed?(decrypt_for, Map.get(context, :actor), nil, policy_context)
  end

  defp forbidden(field), do: %Ash.ForbiddenField{field: field, type: :calculation}

  defp decrypt(nil, _vault, _ctx, _calculation), do: {:ok, nil}

  defp decrypt(%Ash.ForbiddenField{} = forbidden, _vault, _ctx, _calculation),
    do: {:ok, forbidden}

  defp decrypt(blob, vault, ctx, calculation),
    do: AshVault.decrypt_value(vault, blob, ctx, calculation.type, calculation.constraints)
end
