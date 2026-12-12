defmodule AshVault.Cipher do
  @moduledoc """
  Behaviour and registry for AEAD ciphers.

  Each envelope stores the cipher's stable atom ID (for example,
  `:aes_256_gcm_v1`) as a binary. Decryption uses `fetch/1` to look up that ID.
  If you change the vault's default cipher, keep the old one registered so you
  can still read existing values.

  Register custom ciphers by their binary ID.

      config :ash_vault, :ciphers, %{"my_cipher_v1" => MyApp.Ciphers.Custom}
  """

  alias AshVault.Errors.UnsupportedCipher

  @type payload :: %{ciphertext: binary(), nonce: binary(), tag: binary()}

  @doc "The stable identifier written into envelopes."
  @callback id() :: atom()

  @doc "The exact key size, in bytes, this cipher requires."
  @callback key_bytes() :: pos_integer()

  @doc """
  Encrypt `plaintext` under `key`, binding `aad` into the authentication tag.

  `key` can be raw bytes or an opaque `%AshVault.Key{}` handle. If the cipher
  can't use a handle, return `{:error, :opaque_key_unsupported}`. Never substitute
  another key.
  """
  @callback encrypt(plaintext :: binary(), key :: AshVault.Key.t(), aad :: binary()) ::
              {:ok, payload()} | {:error, :opaque_key_unsupported} | {:error, term()}

  @doc """
  Decrypt a payload under `key`, verifying it against `aad`.

  Takes the same `AshVault.Key.t()` union as `c:encrypt/3`.
  """
  @callback decrypt(payload(), key :: AshVault.Key.t(), aad :: binary()) ::
              {:ok, binary()} | {:error, :opaque_key_unsupported} | {:error, term()}

  @builtin %{
    "aes_256_gcm_v1" => AshVault.Ciphers.AES.GCM,
    "openbao_transit_v1" => AshVault.Ciphers.OpenBaoTransit
  }

  @doc """
  Look up a cipher module by id.

  The registry is keyed by the binary id, which is exactly what the envelope stores, so
  the encode and decode directions cannot drift. An atom id is converted with
  `Atom.to_string/1`; untrusted input is never turned into an atom.

  ## Examples

      AshVault.Cipher.fetch(:aes_256_gcm_v1)
      #=> {:ok, AshVault.Ciphers.AES.GCM}

      AshVault.Cipher.fetch("aes_256_gcm_v1")
      #=> {:ok, AshVault.Ciphers.AES.GCM}

      AshVault.Cipher.fetch("nope")
      #=> {:error, %AshVault.Errors.UnsupportedCipher{cipher_id: "nope"}}

  """
  @spec fetch(atom() | binary()) :: {:ok, module()} | {:error, Exception.t()}
  def fetch(id) when is_atom(id) and not is_nil(id) do
    fetch(Atom.to_string(id))
  end

  def fetch(id) when is_binary(id) do
    case Map.fetch(registry(), id) do
      {:ok, module} -> {:ok, module}
      :error -> {:error, UnsupportedCipher.exception(cipher_id: id)}
    end
  end

  def fetch(id) do
    {:error, UnsupportedCipher.exception(cipher_id: id)}
  end

  @doc """
  The full binary-keyed cipher registry: built-in ciphers merged with configured ones.
  """
  @spec registry() :: %{optional(binary()) => module()}
  def registry do
    @builtin
    |> Map.merge(configured())
    |> Map.new(fn {key, module} -> {to_binary_id(key), module} end)
  end

  defp configured do
    case Application.get_env(:ash_vault, :ciphers, %{}) do
      map when is_map(map) -> map
      list when is_list(list) -> Map.new(list)
      _other -> %{}
    end
  end

  defp to_binary_id(key) when is_atom(key), do: Atom.to_string(key)
  defp to_binary_id(key) when is_binary(key), do: key
end
