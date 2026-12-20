defmodule AshVault.Macaroon.Caveats.RecordAttribute do
  @moduledoc """
  Compare a signed caveat with an attribute of the record the token names.

      caveat :region, :string, check: {RecordAttribute, attribute: :home_region}

      caveat :deadline, :utc_datetime_usec,
        check: {RecordAttribute, attribute: :ends_at, deadline?: true}

  A deadline must match the stored instant and still be in the future when
  the verifying read returns. Keep the signed token lifetime separate. A
  shorter token lifetime or an earlier expiry added by a holder still wins.

  Like other caveat checks, this runs on values present in the token.
  Require the intended caveats in the mint action's policy.
  """

  @behaviour AshVault.Macaroon.Caveat

  alias AshVault.Macaroon.CaveatCodec

  @impl true
  def check(value, %{phase: :verify, record: record, now: now}, opts) do
    stored = Map.get(record, Keyword.fetch!(opts, :attribute))

    same?(value, stored) and
      (not Keyword.get(opts, :deadline?, false) or DateTime.before?(now, value))
  end

  def check(_, _, _), do: false

  defp same?(%DateTime{} = value, %DateTime{} = stored),
    do: DateTime.compare(value, stored) == :eq

  defp same?(value, stored), do: value === stored

  @doc false
  def validate(dsl, definition) do
    Enum.find_value(definition.caveats, :ok, fn
      %{check: {__MODULE__, opts}} = caveat ->
        unless valid?(dsl, caveat, opts) do
          {:error,
           Spark.Error.DslError.exception(
             module: Spark.Dsl.Transformer.get_persisted(dsl, :module),
             path: [:ash_vault, :macaroon, definition.name, :caveat, caveat.name],
             message:
               "RecordAttribute requires a matching attribute and :verify phase. " <>
                 "Only datetime caveats support deadline?: true."
           )}
        end

      _ ->
        nil
    end)
  end

  defp valid?(dsl, caveat, opts) do
    with {:ok, opts} <- Keyword.validate(opts, [:attribute, deadline?: false]),
         name when is_atom(name) and not is_nil(name) <- opts[:attribute],
         %{type: type} <- Ash.Resource.Info.attribute(dsl, name),
         {:ok, tag} <- CaveatCodec.tag_for_type(type) do
      caveat.phase == :verify and Ash.Type.get_type(caveat.type) == type and
        (opts[:deadline?] == false or (opts[:deadline?] == true and tag == :datetime))
    else
      _ -> false
    end
  end
end
