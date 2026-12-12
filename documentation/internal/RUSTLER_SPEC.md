# ash_vault_rustler — spec

These notes describe the original implementation plan. Use the
[package README](../../ash_vault_rustler/README.md) for current configuration,
builds and deployment limits.

## Why this exists

Evicting an ETS entry removes a reference. Other processes may still hold the
binary and the BEAM decides when to reclaim it. The native cache owns its copy
of each key and wipes that allocation before freeing it. It can't erase copies
already returned to Elixir.

The design separates the cache backend from the optional opaque handle API.
Both are available in the package.

### Level 1 — the cache (no core contract change)

Select the backend through the vault's `cache:` option.

```elixir
use AshVault.Vault,
  key_provider: AshVault.KeyProviders.OpenBao,
  cache: [backend: AshVaultRustler.KeyCache, ttl: :timer.seconds(30)]
```

The cache stores key bytes in `SecretBuf` allocations. `get_key/2` returns
a binary to the BEAM. The native copy is wiped on eviction, while the
per-operation copy remains subject to garbage collection.

### Level 2 — handle-based keys (opt-in core contract extension)

`KeyProvider.get_key/2` and `current_key/1` can return a binary or an
`%AshVault.Key{ref: term, owner: module}`. A cipher that can't use a handle
returns `{:error, :opaque_key_unsupported}`. The vault reports the provider
and cipher names without trying to extract a key.

`AshVaultRustler.KeyProviders.Opaque` imports a BEAM binary into a fresh handle
on each read. `AshVaultRustler.Cipher` can then use the handle without exporting
the bytes again.

## Rust implementation

The native crate uses `rustler` for the NIF interface, `aes-gcm` for the cipher,
`dashmap` for the cache, `region` for page locking and `zeroize` for cleanup.

- **Scheduler discipline.** Field-sized crypto stays on a normal scheduler; anything that could
  exceed ~1 ms goes to a dirty CPU scheduler. Benchmark and state the threshold chosen.
- **No panics across the boundary.** Every NIF returns a `Result`; a panic must become an
  Elixir error, never a VM abort. Any `unsafe` block gets a comment justifying it, because a
  bug there takes down the whole VM rather than one process.
- **`mlock` is best-effort.** It needs `RLIMIT_MEMLOCK` headroom; failing to lock must warn
  loudly and continue, not silently pretend.
- **Constant-time comparison** for anything comparing secrets.
- Bound the cache by key count and byte size. Current and historical versions
  both default to 30 seconds. Extending either TTL can delay erasure when the
  provider loses a key outside the cluster's eviction path.
- **Never cache the absence of a tombstone.** Caching `destroyed` is monotonic and fail-closed
  and may be cached freely; caching "not destroyed" would resurrect an erased tenant for the
  TTL. This asymmetry is the single most important rule in the package.
- `evict_scope/1` must be synchronous and must complete before `destroy!` returns. In a
  cluster it must evict on every node and FAIL if any node does not acknowledge — reporting
  success while a peer still holds the key is the worst available outcome.

## Distribution

The Rustler package is optional. Consumers verify precompiled artifacts with
`rustler_precompiled`. Set `ASH_VAULT_RUSTLER_BUILD=1` to build from source.
The parent `ash_vault` package has no Rust dependency.

## Tests

- Round-trip against the pure-Elixir cipher: bytes encrypted by one decrypt with the other,
  proving wire compatibility in both directions.
- The full shared provider contract suite (`test/support/key_provider_cases.ex`) against
  `Cached` wrapping Memory, Local and OpenBao.
- **Eviction zeroes:** after `evict_scope/1`, assert the key is gone from the Rust side by its
  own accessor. (Proving a zero from Elixir is not possible; the test asserts the observable
  contract, and the Rust unit test asserts the buffer.)
- Destroy-then-read through a cached provider returns `KeyDestroyed`, never a cached hit.
- TTL expiry returns to the provider rather than serving stale, including during an outage.
- Concurrent access: N processes hammering one scope produce one provider fetch, not N.
- A cipher rejecting an opaque key produces the clear error, never a silent binary fallback.
- Check that the opaque provider returns a handle. The process dictionary and
  message queue can be inspected in tests. They don't expose the full heap.

## Definition of done

Run `cargo test`, `cargo clippy --all-targets -- -D warnings` and the Mix suites
in both packages. See the [release checklist](../../ash_vault_rustler/README.md#releasing-both-packages)
for artifact checks.
