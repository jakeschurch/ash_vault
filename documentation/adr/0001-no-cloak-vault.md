# ADR 0001 — AshVault does not build on `Cloak.Vault`

Status: accepted
Date: 2026-09-21

## Context

AshVault needs the tenant, resource and field to select a key and authenticate
each encrypted value. We looked at [Cloak](https://hex.pm/packages/cloak)
(`cloak 1.1.4`) and its Ash integration, `ash_cloak`.

## What Cloak's architecture actually is

Cloak caches each vault's configuration in ETS.

- `use Cloak.Vault` generates a GenServer (`deps/cloak/lib/cloak/vault.ex:164-286`).
- Config comes from `Application.get_env(@otp_app, __MODULE__, [])` merged with
  `start_link/1` opts, passed once through a user-overridable `init/1`
  (`vault.ex:178-200`). That `init/1` is the only configuration hook and it runs
  **once, at process boot**.
- The resolved config is written to a named `:protected` ETS table
  `:"#{__MODULE__}.Config"` as a single `{:config, config}` row (`vault.ex:172, 288-295`),
  re-written only on `code_change/3` hot upgrade (`vault.ex:212-217`).
- Every call reads that one row: `read_config/1` → `:ets.lookup(table, :config)`
  (`vault.ex:297-304`).

The public API is correspondingly context-free (`vault.ex:223-275`):

```text
encrypt(plaintext)        encrypt!(plaintext)
encrypt(plaintext, label) encrypt!(plaintext, label)
decrypt(ciphertext)       decrypt!(ciphertext)
```

`label` is an atom key into the statically configured `:ciphers` keyword list — a
compile/config-time selector, not a runtime value that can carry a tenant id.

The cipher behaviour has the same shape (`deps/cloak/lib/cloak/cipher.ex:80-92`):

```elixir
@callback encrypt(plaintext, opts) :: {:ok, binary} | :error
@callback decrypt(ciphertext, opts) :: {:ok, binary} | :error
@callback can_decrypt?(ciphertext, opts) :: boolean
```

`opts` is the static keyword list from the `{module, opts}` config tuple — identical on
every call. Decryption key selection is a linear scan calling each configured cipher's
`can_decrypt?/2` with its static opts (`vault.ex:371-375`), matching a TLV key tag baked
into the ciphertext header (`deps/cloak/lib/cloak/tags/encoder.ex`).

## The decision

Neither `Cloak.Vault` nor `Cloak.Cipher` accepts context per call. We considered
two ways to pass the tenant through.

1. Run a vault per tenant. Each tenant adds a process and an ETS table. We'd also
   have to evict cached keys on erasure.
2. Override the generated functions with `defoverridable` (`vault.ex:284`). We'd
   end up reimplementing the vault to get access to external state.

We chose to define `AshVault.Vault` and `AshVault.Cipher`. The vault takes an
`AshVault.Context` on encrypt and decrypt. It passes the key and associated
data directly to the cipher.

## Consequences

- AshVault binds ciphertext to `scope | resource | field` through AEAD associated
  data. Cloak's AES.GCM uses the fixed string `"AES256GCM"`
  (`deps/cloak/lib/cloak/ciphers/aes_gcm.ex:12`), so its tag can't distinguish
  fields, resources or tenants that share a key.
- The envelope records the cipher id and key version. Old rows can still use
  the key that encrypted them after a rotation.
- The vault fetches keys through `AshVault.KeyProvider`. Keeping that store
  separate from PostgreSQL backups lets us erase a scope without rewriting
  the backups.
- AshVault has no runtime dependency on `cloak`. We give up its ciphers and
  `Cloak.Ecto` field types. For a single-key application that doesn't need
  tenant isolation, `ash_cloak` is still a simpler setup.

## Reusable concepts we did take from `ash_cloak`

- Splitting each encrypted attribute into a persisted `encrypted_*` column plus a
  non-persisted plaintext view.
- Using `Ash.Type.dump_to_embedded/3` / `Ash.Type.cast_from_embedded/3` to preserve Ash
  type information across the crypto boundary instead of serializing raw structs.
- Exposing the decrypted value as an Ash calculation so field policies and loading behave
  normally.
