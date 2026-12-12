defmodule AshVault.Errors.SerializationFailed do
  @moduledoc """
  Raised when an Ash type can't convert a field to its embedded representation
  for encryption or cast it back after decryption.

  ## The `:reason` field is redacted

  A custom type can include the rejected plaintext in its error or even in
  the message. `exception/1` redacts the result of `Ash.Type.dump_to_embedded/3`
  or `Ash.Type.cast_from_embedded/3` before storing it. Both `inspect/1` and
  Ash's error aggregation read the struct directly.

  The reason keeps the callback name and the shape of lists and tuples. A map
  keeps its shape only if every key is an atom or integer. Otherwise the whole
  map becomes `{:redacted, :map}`. Only atom and integer values survive.
  Structs, other values and deeply nested terms become `{:redacted, kind}`.

      {:dump_to_embedded, :error}
      {:dump_to_embedded, {:error, [index: 0]}}
      {:cast_from_embedded, {:error, [field: :email, message: {:redacted, :binary}]}}

  Even a short excerpt of a message can disclose the whole value. Use
  `:resource`, `:field` and `:type` to locate the callback and reproduce the
  error with a value you're allowed to see.
  """

  use Splode.Error, fields: [:resource, :field, :type, :reason], class: :invalid

  @max_depth 6

  @doc """
  Redact `:reason` before storing it on the error struct.
  """
  @impl true
  def exception(opts) do
    opts
    |> update_reason()
    |> super()
  end

  defp update_reason(opts) when is_list(opts) do
    case Keyword.fetch(opts, :reason) do
      {:ok, reason} -> Keyword.put(opts, :reason, redact_reason(reason))
      :error -> opts
    end
  end

  defp update_reason(opts), do: opts

  @doc """
  Keep the diagnostic shape of an `Ash.Type` callback result as described above.
  """
  @spec redact_reason(term()) :: term()
  def redact_reason({callback, term}) when callback in [:dump_to_embedded, :cast_from_embedded] do
    {callback, redact(term, 0)}
  end

  def redact_reason(other), do: redact(other, 0)

  defp redact(_term, depth) when depth > @max_depth, do: {:redacted, :nested}

  # Atoms and integers are the only leaves that survive. Both are, in practice, code —
  # `:error`, a field name, an array index — rather than data.
  defp redact(term, _depth) when is_atom(term) or is_integer(term), do: term

  defp redact(%struct{}, _depth), do: {:redacted, struct}

  defp redact(term, depth) when is_list(term) do
    if Keyword.keyword?(term) do
      Enum.map(term, fn {key, value} -> {key, redact(value, depth + 1)} end)
    else
      Enum.map(term, &redact(&1, depth + 1))
    end
  end

  defp redact(term, depth) when is_tuple(term) do
    term
    |> Tuple.to_list()
    |> Enum.map(&redact(&1, depth + 1))
    |> List.to_tuple()
  end

  defp redact(term, depth) when is_map(term) do
    # Map *keys* are only preserved when they are themselves code-shaped. Redacting a
    # binary key would collapse distinct keys onto one another, so the whole map goes.
    if Enum.all?(Map.keys(term), &(is_atom(&1) or is_integer(&1))) do
      Map.new(term, fn {key, value} -> {key, redact(value, depth + 1)} end)
    else
      {:redacted, :map}
    end
  end

  defp redact(term, _depth), do: {:redacted, kind(term)}

  # Exhaustive for everything `redact/2` has not already matched: atoms, integers,
  # structs, lists, tuples and maps never reach here.
  defp kind(term) when is_binary(term), do: :binary
  defp kind(term) when is_bitstring(term), do: :bitstring
  defp kind(term) when is_float(term), do: :float
  defp kind(term) when is_function(term), do: :function
  defp kind(term) when is_pid(term), do: :pid
  defp kind(term) when is_reference(term), do: :reference
  defp kind(term) when is_port(term), do: :port

  def message(%{resource: resource, field: field, type: type, reason: reason}) do
    """
    Could not serialize #{inspect(resource)}.#{field} (type #{inspect(type)}) for encryption.

    #{inspect(reason)}

    The reason above is redacted: `{:redacted, _}` stands where a type-controlled value
    was dropped, because that value is the plaintext this error exists to protect.
    """
  end
end
