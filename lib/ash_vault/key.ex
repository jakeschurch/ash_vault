defmodule AshVault.Key do
  @moduledoc """
  The key a provider passes to a cipher. It can be raw bytes or an opaque handle.

      @type t :: binary() | %AshVault.Key{ref: term(), owner: module()}

  `AshVault.Ciphers.AES.GCM` takes a 32-byte binary. For keys that stay in
  OpenBao, pair `AshVault.KeyProviders.OpenBaoTransit` with
  `AshVault.Ciphers.OpenBaoTransit`. They pass a handle between them.

  ## Why a handle

  A cache can evict its copy of a binary key. It can't zero copies that callers
  still hold. The BEAM manages their lifetime.

  A handle lets the cipher use a key without copying its bytes into an Elixir
  process. For example, a NIF can keep the bytes in native memory and zero them
  when the resource is released. OpenBao can perform the operation on the server.

  ## The contract

  A provider can return `%AshVault.Key{}` from `get_key/2` or in the `:key` field
  of the result from `current_key/1`. The `:owner` field identifies the provider.

  If a cipher can't use the handle, it must return `{:error, :opaque_key_unsupported}`.
  Never fall back to another key. `AshVault.Vault.Runtime` raises
  `AshVault.Errors.OpaqueKeyUnsupported` and names the cipher.

  ## Inspect is redacted

  `inspect/1` shows only the owner so logs can't link operations by their handle.
  """

  @derive {Inspect, only: [:owner]}
  defstruct [:ref, :owner]

  @typedoc """
  A key: either raw bytes, or an opaque handle to bytes held outside the BEAM heap.
  """
  @type t :: binary() | opaque()

  @typedoc """
  Only the owner defines how to interpret `:ref`. It can be a NIF resource or,
  for `AshVault.KeyProviders.OpenBaoTransit` data keys, a
  `{transit_key_name, version}` pair.
  """
  @type opaque :: %__MODULE__{ref: term(), owner: module()}

  @doc """
  Whether a key is an opaque handle rather than raw bytes.

  ## Examples

      iex> AshVault.Key.opaque?(<<0::256>>)
      false

  """
  @spec opaque?(t()) :: boolean()
  def opaque?(%__MODULE__{}), do: true
  def opaque?(_key), do: false

  @doc """
  The module that produced a handle, or `nil` for a raw binary key.

  ## Examples

      iex> AshVault.Key.owner(<<0::256>>)
      nil

  """
  @spec owner(t()) :: module() | nil
  def owner(%__MODULE__{owner: owner}), do: owner
  def owner(_key), do: nil

  @doc """
  Whether a term is a usable key at all.

  ## Examples

      iex> AshVault.Key.key?(<<0::256>>)
      true

      iex> AshVault.Key.key?(:nope)
      false

  A handle is usable when it has both a `:ref` and an owner to interpret it. The `:ref`
  is deliberately not required to be a `reference()`: a provider whose key material is
  not on this node at all — `AshVault.KeyProviders.OpenBaoTransit` — names it rather than
  pointing at it.

      iex> AshVault.Key.key?(%AshVault.Key{ref: nil, owner: nil})
      false

  """
  @spec key?(term()) :: boolean()
  def key?(key) when is_binary(key), do: true

  def key?(%__MODULE__{ref: ref, owner: owner})
      when not is_nil(ref) and is_atom(owner) and not is_nil(owner),
      do: true

  def key?(_key), do: false
end
