defmodule AshVault.Scope do
  @moduledoc """
  Behaviour for resolving the *encryption scope* of an operation.

  Everything in a scope shares key material. Destroying a scope's keys erases
  every encrypted value in that scope. Most multitenant apps use one scope per
  tenant. Single-tenant apps can use a constant.

  Return a binary that's **stable across processes and releases**. Avoid
  `:erlang.term_to_binary/1` on a struct. Its encoding can change after an OTP
  upgrade, leaving existing ciphertext under a scope you can no longer resolve.

  Built-in implementations: `AshVault.Scopes.AshTenant` and `AshVault.Scopes.Global`.
  """

  @doc """
  Resolve the scope for an operation, raising `AshVault.Errors.MissingScope` when it
  cannot be determined.
  """
  @callback resolve!(AshVault.Context.t()) :: term()

  @doc """
  Describe an invalid scope without putting personal data in an error.

  A tenant ID or record could end up in logs and traces. This function reports
  the struct name, atom keys of a map, or the type and size where applicable.
  `AshVault.Scopes.AshTenant.describe_tenant/1` also distinguishes a missing
  `:id` from one set to `nil` on a struct.
  """
  @spec describe(term()) :: binary()
  def describe(term) when is_binary(term), do: "a #{byte_size(term)}-byte binary"
  def describe(term) when is_atom(term) and not is_nil(term), do: "an atom"
  def describe(nil), do: "nil"
  def describe(term) when is_integer(term), do: "an integer"
  def describe(%struct{}), do: "a %#{inspect(struct)}{}"

  def describe(term) when is_map(term) do
    "a map with keys #{inspect(term |> Map.keys() |> Enum.filter(&is_atom/1) |> Enum.sort())}"
  end

  def describe(term) when is_list(term), do: "a list of #{length(term)} element(s)"
  def describe(term) when is_tuple(term), do: "a #{tuple_size(term)}-tuple"
  def describe(term) when is_float(term), do: "a float"
  def describe(term) when is_pid(term), do: "a pid"
  def describe(term) when is_reference(term), do: "a reference"
  def describe(term) when is_function(term), do: "a function"
  def describe(_term), do: "a term of an unsupported type"

  @doc """
  Return a stable fingerprint for logs.

  Use this to group events for the same scope without logging a tenant ID.
  It returns `sha256:` followed by the first 12 hexadecimal digits of the
  scope's SHA-256 digest. Anyone who knows a candidate ID can check for a
  match, so treat the fingerprint as potentially identifying.

  Pass a resolved binary scope. Use `describe/1` to report invalid scopes.
  """
  @spec fingerprint(binary()) :: binary()
  def fingerprint(scope) when is_binary(scope) do
    digest =
      :sha256
      |> :crypto.hash(scope)
      |> Base.encode16(case: :lower)
      |> binary_part(0, 12)

    "sha256:" <> digest
  end
end
