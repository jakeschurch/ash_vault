defmodule AshVault.Macaroon.Validations.EncodableCaveats do
  @moduledoc """
  Reject a create before it reserves an identity with a value that cannot
  fit in a record-bound caveat. Place the validation after the changes
  that set the attributes.

      validate {AshVault.Macaroon.Validations.EncodableCaveats, macaroon: :api}

  Checks each `AshVault.Macaroon.Caveats.RecordAttribute` declaration using
  its token name and type. The mint action still checks the complete token.
  """

  use Ash.Resource.Validation

  alias AshVault.Macaroon.CaveatCodec
  alias AshVault.Macaroon.Caveats.RecordAttribute

  @impl true
  def validate(changeset, opts, _context) do
    case AshVault.Info.macaroon(changeset.resource, Keyword.fetch!(opts, :macaroon)) do
      nil -> {:error, "unknown macaroon"}
      definition -> Enum.find_value(definition.caveats, :ok, &invalid_caveat(&1, changeset))
    end
  end

  defp invalid_caveat(%{check: {RecordAttribute, opts}} = caveat, changeset) do
    attribute = Keyword.fetch!(opts, :attribute)
    value = Ash.Changeset.get_attribute(changeset, attribute)
    {:ok, tag} = CaveatCodec.tag_for_type(caveat.type)

    case CaveatCodec.encode(Atom.to_string(caveat.name), tag, value) do
      {:ok, _} -> nil
      {:error, _} -> {:error, field: attribute, message: "cannot encode macaroon caveat"}
    end
  end

  defp invalid_caveat(_, _), do: nil
end
