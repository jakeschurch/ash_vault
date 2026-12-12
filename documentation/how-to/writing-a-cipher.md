# Writing a cipher

Start with `AshVault.Ciphers.AES.GCM` for local encryption or
`AshVault.Ciphers.OpenBaoTransit` to encrypt in OpenBao. Write your own
cipher if you need different hardware or an algorithm those implementations
don't support.

## The contract

```elixir
@type payload :: %{ciphertext: binary(), nonce: binary(), tag: binary()}

@callback id() :: atom()
@callback key_bytes() :: pos_integer()
@callback encrypt(plaintext :: binary(), key :: AshVault.Key.t(), aad :: binary()) ::
            {:ok, payload()} | {:error, term()}
@callback decrypt(payload(), key :: AshVault.Key.t(), aad :: binary()) ::
            {:ok, binary()} | {:error, term()}
```

* **Version the id.** Every envelope records `id/0`. If you change the
  algorithm, parameters or framing, use a new id and keep the old decoder available.
* **Authenticate the associated data.** Use AEAD and pass the supplied `aad`
  unchanged. It binds the ciphertext to the scope, resource and field so the
  value can't move between tenants or columns. See
  [the threat model](../topics/threat-model.md).
* **Generate a fresh nonce for every encryption.** Never derive it from the
  row. Reusing a GCM nonce with the same key breaks confidentiality and
  authentication.
* **Report the exact key size.** `AshVault.Vault.verify_key_sizes!/2` checks
  `key_bytes/0` against the provider at compile time where possible. Return
  `{:error, {:invalid_key_size, n}}` at runtime for a key of the wrong size.
  The vault raises `AshVault.Errors.KeySizeMismatch`.
* **Handle opaque keys explicitly.** If you need raw key bytes and the
  provider passes an `AshVault.Key` handle, return
  `{:error, :opaque_key_unsupported}`.
* **Return `{:error, :auth_failed}` for failed authentication.** The vault
  raises `AshVault.Errors.CiphertextIntegrityFailed` on decrypt. For a
  remote cipher, preserve `ProviderUnavailable` and `ProviderForbidden` so
  the operator can tell an outage or refusal from a failed tag check.

## Failure modes that matter

### Validate nonce and tag lengths yourself, before `:crypto`

The envelope stores nonce and tag lengths alongside the ciphertext. Both
lengths come from the database. OTP 29 accepts short nonces and truncated
GCM tags, so a successful call alone doesn't tell you whether the inputs
matched your format.

Check the exact lengths before calling `:crypto`. For AES-256-GCM, AshVault
requires a 12-byte nonce and a 16-byte tag.

```elixir
defp validate_nonce(nonce) when byte_size(nonce) == @nonce_bytes, do: :ok
defp validate_nonce(_nonce), do: {:error, :auth_failed}

defp validate_tag(tag) when byte_size(tag) == @tag_bytes, do: :ok
defp validate_tag(_tag), do: {:error, :auth_failed}
```

Keep both lengths fixed for a given cipher id.

### Do not let `:crypto` raise through

`:crypto` can raise on malformed input from the database. Catch the exception
inside the cipher.

```elixir
defp safe_decrypt(ciphertext, key, nonce, tag, aad) do
  :crypto.crypto_one_time_aead(@cipher, key, nonce, ciphertext, aad, tag, false)
rescue
  _ -> :error
end
```

This lets `decrypt/3` report a failed authentication through the usual
error path.

### Add a total fallback clause

```elixir
def decrypt(_payload, _key, _aad), do: {:error, :auth_failed}
```

Return an error if any of the three payload fields is missing or isn't a binary.

## A worked example

This ChaCha20-Poly1305 cipher uses 32-byte keys, 12-byte nonces and 16-byte tags.

```elixir
defmodule MyApp.Ciphers.ChaCha20Poly1305 do
  @moduledoc """
  ChaCha20-Poly1305 for AshVault.

  32-byte keys, fresh 12-byte nonces per encryption, 16-byte tags. The AshVault
  associated data is bound into the tag, so a value only decrypts under the same
  scope, resource and field.
  """

  @behaviour AshVault.Cipher

  @cipher :chacha20_poly1305
  @key_bytes 32
  @nonce_bytes 12
  @tag_bytes 16

  @impl AshVault.Cipher
  def id, do: :chacha20_poly1305_v1

  @impl AshVault.Cipher
  def key_bytes, do: @key_bytes

  @impl AshVault.Cipher
  def encrypt(plaintext, key, aad)
      when is_binary(plaintext) and is_binary(key) and is_binary(aad) do
    with :ok <- validate_key(key) do
      nonce = :crypto.strong_rand_bytes(@nonce_bytes)

      {ciphertext, tag} =
        :crypto.crypto_one_time_aead(@cipher, key, nonce, plaintext, aad, true)

      {:ok, %{ciphertext: ciphertext, nonce: nonce, tag: tag}}
    end
  end

  def encrypt(_plaintext, %AshVault.Key{}, _aad), do: {:error, :opaque_key_unsupported}

  @impl AshVault.Cipher
  def decrypt(%{ciphertext: ciphertext, nonce: nonce, tag: tag}, key, aad)
      when is_binary(ciphertext) and is_binary(nonce) and is_binary(tag) and
             is_binary(key) and is_binary(aad) do
    with :ok <- validate_key(key),
         :ok <- validate_nonce(nonce),
         :ok <- validate_tag(tag) do
      case safe_decrypt(ciphertext, key, nonce, tag, aad) do
        plaintext when is_binary(plaintext) -> {:ok, plaintext}
        _other -> {:error, :auth_failed}
      end
    end
  end

  def decrypt(_payload, %AshVault.Key{}, _aad), do: {:error, :opaque_key_unsupported}
  def decrypt(_payload, _key, _aad), do: {:error, :auth_failed}

  defp safe_decrypt(ciphertext, key, nonce, tag, aad) do
    :crypto.crypto_one_time_aead(@cipher, key, nonce, ciphertext, aad, tag, false)
  rescue
    _ -> :error
  end

  defp validate_key(key) when byte_size(key) == @key_bytes, do: :ok
  defp validate_key(key), do: {:error, {:invalid_key_size, byte_size(key)}}

  defp validate_nonce(nonce) when byte_size(nonce) == @nonce_bytes, do: :ok
  defp validate_nonce(_nonce), do: {:error, :auth_failed}

  defp validate_tag(tag) when byte_size(tag) == @tag_bytes, do: :ok
  defp validate_tag(_tag), do: {:error, :auth_failed}
end
```

## Registering it

Register the cipher under the binary id stored in the envelope. The vault
uses this registry for decryption.

```elixir
# config/config.exs
config :ash_vault, :ciphers, %{
  "chacha20_poly1305_v1" => MyApp.Ciphers.ChaCha20Poly1305
}
```

Then select the cipher for new writes.

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault,
    key_provider: MyApp.KeyProviders.Sql,
    cipher: MyApp.Ciphers.ChaCha20Poly1305
end
```

Leave each old cipher in the registry while any rows or backups refer to
it. `AshVault.Vault.Runtime` reads the cipher id from the envelope on every
decrypt. Removing the old mapping too soon gives you this error.

```
Unsupported cipher: "chacha20_poly1305_v1".

Register it under `config :ash_vault, :ciphers, %{...}` if this build should support it.
```

To move existing rows to the new cipher, read each encrypted field and
write its value back through Ash. That uses the current cipher and key.
See [rotation](../topics/rotation.md).

## Testing it

See `test/ash_vault/ciphers/aes_gcm_test.exs` and
`test/ash_vault/cipher_test.exs` for examples.

* Round-trip empty plaintext and a large value (1 MB).
* Change the ciphertext, tag, nonce, key and AAD one at a time. Each change
  should cause authentication to fail.
* Check that 1,000 encryptions produce 1,000 distinct nonces.
* Check that a wrong-sized key returns `{:error, {:invalid_key_size, n}}`.
* Reject short nonces and truncated tags (1, 2, 4, 8 and 12 bytes).
* Check that `AshVault.Cipher.fetch("your_id")` returns `{:ok, YourModule}`.

## Related

* `AshVault.Cipher`, `AshVault.Ciphers.AES.GCM`
* [Architecture](../topics/architecture.md) — where the AAD comes from
* [Threat model](../topics/threat-model.md)
