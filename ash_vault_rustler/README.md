# ash_vault_rustler

Use this optional package when you need to overwrite cached key bytes on eviction.
It provides a native key cache and an AES-256-GCM cipher for AshVault. The cache
owns its copy of each key and zeroes that copy before freeing it. Key binaries
already returned to Elixir can still live on the BEAM heap.

## Installation

Update both packages with `mix deps.update ash_vault ash_vault_rustler`.
Starting with 0.3.4, AshVaultRustler requires the exact matching AshVault
version. For older releases, check both entries in `mix.lock`.

```elixir
def deps do
  [
    {:ash_vault, "~> 0.3.4"},
    {:ash_vault_rustler, "~> 0.3.4"}
  ]
end
```

```elixir
use AshVault.Vault,
  key_provider: MyApp.Keys,
  cache: [backend: AshVaultRustler.KeyCache, ttl: :timer.seconds(30)]
```

## Choosing a cache

AshVault leaves caching off by default. If you enable it, ETS and Rustler both
remove entries synchronously. A process that already read a key from ETS can
still hold a reference to its bytes. Rustler can overwrite the cache's own copy
because it controls the allocation.

| | `AshVault.KeyCaches.ETS` | `AshVaultRustler.KeyCache` |
|---|---|---|
| Eviction is synchronous | yes | yes |
| Eviction is observable (no later read can see it) | yes | yes |
| Generation fence against a racing repopulate | yes | yes |
| **Eviction overwrites the bytes** | **no** | **yes** |
| Key pages `mlock`ed out of swap | no | yes (best effort) |
| Needs a Rust toolchain or a precompiled artifact | no | yes |

### What happens on erasure

With cluster eviction enabled, `AshVault.KeyProviders.Cached` waits for every
connected node to acknowledge eviction. If a node fails to respond, the destroy
operation reports an error. A generation check stops a lookup that started before
eviction from writing its result back afterwards.

If you delete a key directly in OpenBao or erase it from an unconnected node,
allow for in-flight provider reads plus the longer of `ttl` and `historical_ttl`.
The TTL starts at insertion. Both default to 30 seconds.

Upgrade all peers before switching cache backends. Each peer now uses its
own backend for eviction. Older peers cannot acknowledge the new callback.
Retry failed destroys after the upgrade. Flush disconnected nodes before
they return to service.

A confirmed `{:error, :destroyed}` can be cached without expiry. A missing
tombstone, a missing key or a failed request says nothing about whether a
scope will be readable on the next call. The cache doesn't store those results.

### How much memory to reserve

Each key gets its own page so unlocking one key can't unlock another. On a host
with 4 KiB pages, 1,024 keys of 32 bytes each use 32 KiB of key material and
can lock 4 MiB of RAM. Size `max_entries` against `RLIMIT_MEMLOCK`.
`max_bytes` measures key bytes.

A 64 KiB lock limit fits at most sixteen 4 KiB pages. If `mlock` fails, caching
continues and the node logs a warning once. Check `AshVaultRustler.mlock_status/0`
and alert on a nonzero `:failed` count.

Code running in a compromised application can still request keys. See the
[threat model](https://hexdocs.pm/ash_vault/threat-model.html).

## Configuration

### Set the cipher for both reads and writes

The vault's `:cipher` option selects the implementation for writes. On reads,
`AshVault.Vault.Runtime.decrypt!/3` looks up the cipher ID from the envelope in
`AshVault.Cipher.registry/0`. That lets older rows keep working after you change
the default.

`AshVaultRustler.Cipher` and `AshVault.Ciphers.AES.GCM` share the ID
`:aes_256_gcm_v1`, a 12-byte nonce, a 16-byte tag and the same associated data.
Either implementation can read the other's ciphertext with a binary key.
**Opaque handles require the native cipher in both places.**

```elixir
# Vault module
use AshVault.Vault, key_provider: MyApp.Keys, cipher: AshVaultRustler.Cipher

# Application configuration
config :ash_vault, :ciphers, %{"aes_256_gcm_v1" => AshVaultRustler.Cipher}
```

### The cache

```elixir
use AshVault.Vault,
  key_provider: MyApp.Keys,
  cache: [
    backend: AshVaultRustler.KeyCache,
    ttl: :timer.seconds(30),          # current key lifetime
    historical_ttl: :timer.seconds(30),
    max_entries: 1_024,
    max_bytes: 1_048_576,
    cluster: true,                    # evict on every connected node, fail if any doesn't ack
    evict_timeout: 5_000
  ]
```

Run `MyApp.Vault.setup()` during deployment. Supervise the provider and cache together:

```elixir
children = MyApp.Vault.child_specs()
```

If the cache is down, reads go directly to the provider.

### Opaque keys

```elixir
defmodule MyApp.OpaqueKeys do
  use AshVaultRustler.KeyProviders.Opaque, provider: AshVault.KeyProviders.OpenBao
end

use AshVault.Vault, key_provider: MyApp.OpaqueKeys, cipher: AshVaultRustler.Cipher
config :ash_vault, :ciphers, %{"aes_256_gcm_v1" => AshVaultRustler.Cipher}
```

Opaque imports a binary into a new handle on each read, even on a cache hit.
The native cipher can reuse the handle without exporting the key. An incompatible
cipher raises `AshVault.Errors.OpaqueKeyUnsupported` and names both modules.

To reduce OpenBao calls, put a byte cache **inside** Opaque. The vault's `cache:`
option puts Cached outside Opaque, where it cannot store the handles.

```elixir
defmodule MyApp.CachedKeys do
  use AshVault.KeyProviders.Cached,
    provider: AshVault.KeyProviders.OpenBao,
    backend: AshVaultRustler.KeyCache
end

defmodule MyApp.OpaqueKeys do
  use AshVaultRustler.KeyProviders.Opaque, provider: MyApp.CachedKeys
end
```

Use the same vault and cipher registry as above. The vault's `setup/0` and
`child_specs/0` follow both wrappers to the underlying provider.

## Scheduler benchmarks

`AshVaultRustler.Cipher` uses a normal scheduler below 64 KiB and a dirty CPU
scheduler at or above that size. Run `mix run bench/scheduler_bench.exs` on your
deployment hardware before adjusting this threshold. These measurements come
from a machine with AES-NI.

| plaintext | normal scheduler | dirty CPU scheduler | OTP `:crypto` |
|---:|---:|---:|---:|
| 16 B | 1.20 µs | 1.73 µs | 1.90 µs |
| 64 B | 0.68 µs | — | — |
| 1 KiB | 1.70 µs | 3.04 µs | 2.72 µs |
| 4 KiB | 3.92 µs | — | — |
| 16 KiB | 13.6 µs | — | — |
| 64 KiB | 46.4 µs | 80.9 µs | 42.0 µs |
| 256 KiB | 319 µs | — | — |
| 1 MiB | 1529 µs | 1055 µs | 715 µs |
| 4 MiB | 5958 µs | 5392 µs | — |

The benchmark also measures cache hits and eviction of populated scopes for both
native and ETS caches. It seeds the entries outside the timed operations.

Dispatching to a dirty scheduler costs about 0.5–1 µs in the small examples above.
The 64 KiB threshold keeps short calls on a normal scheduler and leaves room
under the BEAM's approximate 1 ms budget on slower CPUs. Cache reads stay on
normal schedulers.

To change the threshold, set the number of bytes in your application config.

```elixir
config :ash_vault_rustler, dirty_threshold_bytes: 262_144
```

At 1 MiB the OTP cipher was faster in this run. Choose the native cipher if
you need opaque handles, and measure your own payloads before switching for speed.

## Native code and tests

* The cipher uses RustCrypto's `aes-gcm` and checks nonce and tag lengths before
  decryption. It clears unauthenticated plaintext if verification fails.
* Rustler catches unwinding Rust panics at the NIF boundary. `test/panic_test.exs`
  checks that the caller receives an error. Native memory errors can still crash
  the VM. Review the `SAFETY` comments in `native/ashvault_nif/src/secret.rs`
  when changing the allocator or its cleanup code.
* `test/cluster_eviction_test.exs` checks how the provider interprets replies.
  `test/cluster_eviction_peer_test.exs` starts peer nodes and exercises the
  actual eviction calls, including timeouts, disconnects and rejected requests.
  Only a positive acknowledgement from every connected node counts as success
  when cluster eviction is enabled.

## Distribution

Consumers download a precompiled NIF through `rustler_precompiled` and verify it against
`checksum-Elixir.AshVaultRustler.Native.exs`. A Rust toolchain is needed only when
`ASH_VAULT_RUSTLER_BUILD=1` forces a source build. The setting is read at compile time;
run `mix deps.compile ash_vault_rustler --force` after changing it.

Artifacts cover Linux GNU and musl, plus macOS, on x86_64 and aarch64. Each uses NIF API
2.16, supported by OTP 24 and later. The package's Elixir requirement still applies.

### Releasing both packages

1. Update both Mix projects, the native crate and lockfile, and the changelog.
   Run the suites locally and dispatch **Release** with `dry_run=true` on the
   branch. It tests all six archives and dry-runs the parent Hex publication.
2. Merge the paired version bump to Forgejo `main`. Once automatic tagging is
   enabled, the tagger creates the lightweight `ash_vault_rustler-v<version>`
   and signed `v<version>` tags on that merge. Until cutover, push the
   lightweight tag to Forgejo manually, wait for it to appear on GitHub,
   then push the signed tag to Forgejo at the same commit.
3. GitHub publishes all six native archives and compares the downloads with
   the tested checksums. GitHub publishes to Hex by default. When the repository
   variable `HEX_PUBLISHER=margo` is set, only Margo publishes to Hex. Follow
   the [signed release](https://github.com/jakeschurch/ash_vault/blob/main/ci/releases/hex/release.yaml) in the source repository.
   Verify both Hex packages and compile them in a clean consumer with the
   default precompiled build.
4. Open a checksum PR on Forgejo with `checksum-Elixir.AshVaultRustler.Native.exs`
   from the Rustler Hex package. Compare it with the `nif-checksum-v<version>`
   workflow artifact and all six downloads before merging.

If GitHub publication stops before Hex, use **Re-run all jobs** on the original run.
A complete upload is reused only if it matches that run's tested archives.
If those artifacts have expired, stop and investigate.
Investigate any partial upload or partial Hex publication before retrying.
Never rebuild or replace binaries already pinned by consumers.

---

## Building and testing

Use the Nix shell for the native toolchain. Run these commands from the repository root.

```sh
nix develop --command bash -c 'cd ash_vault_rustler && ASH_VAULT_RUSTLER_BUILD=1 mix test'
nix develop --command bash -c 'cd ash_vault_rustler/native/ashvault_nif && cargo test'
nix develop --command bash -c 'cd ash_vault_rustler/native/ashvault_nif && cargo clippy --all-targets -- -D warnings'
nix develop --command bash -c 'cd ash_vault_rustler && mix run bench/scheduler_bench.exs'
```

The Elixir suite runs the parent package's `AshVault.KeyProvider` contract tests
against `AshVault.KeyProviders.Cached` with both cache backends. The symlink in
`test/parent_support/` keeps the two suites on the same cases.
