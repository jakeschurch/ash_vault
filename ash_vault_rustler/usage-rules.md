# Rules for working with AshVaultRustler

AshVaultRustler is an optional native key cache and AES-256-GCM cipher for AshVault.
Read AshVault's own usage rules before changing encrypted resources or key providers.
Update both packages together with `mix deps.update ash_vault ash_vault_rustler`.
Keep the exact AshVault requirement intact when overriding dependency sources.

## Configure the cipher and registry together

```elixir
use AshVault.Vault,
  key_provider: MyApp.Keys,
  cipher: AshVaultRustler.Cipher

config :ash_vault, :ciphers, %{"aes_256_gcm_v1" => AshVaultRustler.Cipher}
```

The vault selects the cipher for writes. The envelope registry selects it for reads.
Both must select the native cipher when keys are opaque handles. The native cipher
shares the built-in AES-256-GCM wire format, so existing ciphertext remains readable.
Never unwrap an opaque handle or fall back to exporting key bytes after an error.

## Cache only with an explicit erasure budget

```elixir
use AshVault.Vault,
  key_provider: MyApp.Keys,
  cache: [backend: AshVaultRustler.KeyCache, ttl: :timer.seconds(30),
          historical_ttl: :timer.seconds(30), max_entries: 1_024, cluster: true]
```

Supervise the generated provider using `MyApp.Vault.child_specs/0` and run
`MyApp.Vault.setup/0`. Keep cluster eviction enabled. Treat a missing acknowledgement
as a failed erasure. Upgrade every peer before changing backends. For out-of-band
erasure, allow for in-flight reads plus the TTL after insertion. A full flush
fences pending writes. If the native cache owner dies, reads miss and its native
cache is wiped. Never cache absence of a tombstone,
missing keys or transport failures as evidence that a scope is live.

The native cache zeroes its authoritative copy on eviction. Returning a binary still
copies key material onto the BEAM heap, where it cannot be synchronously zeroed.
For opaque handles, wrap a byte-returning provider with
`use AshVaultRustler.KeyProviders.Opaque, provider: MyApp.Keys` and use the native
cipher and registry above. For cache hits, wrap a Cached byte provider with Opaque.
The vault's `cache:` option over Opaque bypasses caching for key handles. Each read
through Opaque imports a binary into a fresh handle, even when the byte cache hits.
Vault setup and supervision follow both wrappers to the underlying provider.

## Size locked memory by entries

Each key gets a page-aligned allocation, typically 4 KiB. `max_bytes` counts
key bytes. Size `max_entries` against the process's `RLIMIT_MEMLOCK`. Tombstones
appear in `stats/1` but don't use key slots under `max_entries`.

Page locking is best effort. Check `AshVaultRustler.mlock_status/0` and investigate
any nonzero `failed` count. Unlocked pages can reach swap.

## Build and verify

Consumers use verified precompiled artifacts by default. Set
`ASH_VAULT_RUSTLER_BUILD=1` to build from source with a Rust and C toolchain.
Keep committed `checksum-*.exs` files in the package and regenerate checksums with
`mix nif.checksum` after a release build. Never disable checksum validation.
Run this package's tests with `ASH_VAULT_RUSTLER_BUILD=1 mix test` in the repository's
Nix development shell. Preserve the parent package's error taxonomy and never put
keys, plaintext or bearer tokens in errors, logs or telemetry.
