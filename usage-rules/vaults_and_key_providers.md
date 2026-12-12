# Vaults and key providers

## The one rule that matters

**The key store must be a different system from the database**, and must not be in the
database's backup, snapshot or volume. If one restore brings back both keys and ciphertext,
crypto-erasure is defeated.

## Defining a vault

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.OpenBao
end
```

| Option | Default |
|---|---|
| `:key_provider` | required |
| `:cipher` | `AshVault.Ciphers.AES.GCM` |
| `:mac` | `AshVault.Macs.HmacSha256` (`AshVault.Macs.OpenBaoTransit` over `OpenBaoTransit`) |
| `:envelope` | `AshVault.Envelope.V1` |
| `:scope` | `AshVault.Scopes.AshTenant` (use `AshVault.Scopes.Global` if not multitenant) |
| `:rotation_policy` | `AshVault.RotationPolicies.Manual` |
| `:otp_app` | the app the vault is compiled into |
| `:cache` | `false` |

Defaults are right for almost everyone. One vault per application; resources point at it with
`vault MyApp.Vault`.

## Providers

| Provider | Use for | Notes |
|---|---|---|
| `AshVault.KeyProviders.Memory` | tests/dev only | Keys die with the process. Never production |
| `AshVault.KeyProviders.Local` | single node | Directory of key files; needs `mix ash_vault.local.init` first |
| `AshVault.KeyProviders.OpenBao` | production, multi-node | OpenBao/Vault transit; keys exported to the BEAM |
| `AshVault.KeyProviders.OpenBaoTransit` | keys must never enter the BEAM | Needs `cipher: AshVault.Ciphers.OpenBaoTransit`; slower (about 3 calls per value); **no searchable fields** |
| `AshVault.KeyProviders.Cached` | wrapper, via `cache:` | See below |

## Start and set up the provider

Do not hand-write `case` per provider; the vault answers for its provider.

```elixir
# application.ex
children = [MyApp.Repo] ++ MyApp.Vault.child_specs()

# deploy step / release command (idempotent; never on every boot)
:ok = MyApp.Vault.setup()
```

- `Local` refuses to start without an initialised root (`mix ash_vault.local.init <dir>`
  creates it with mode 0700 and a `.ash_vault_root` sentinel). That refusal protects against an
  unmounted volume looking like an empty key store. Do not "fix" it by creating the sentinel by
  hand on the wrong filesystem.
- `Local` scopes must be non-empty binaries. Every operation checks the initialized root
  and sentinel against the store opened at startup; a missing, unreadable or replaced
  store is `ProviderUnavailable`. Restore the original volume; never initialize an empty
  replacement to make the error go away.
- `OpenBao` needs no process; `setup/0` mounts the KV engine that holds tombstones.

## Configuration

Per provider module, under your own OTP app (or `:ash_vault`, which your app merges over):

```elixir
config :my_app, AshVault.KeyProviders.Local, root: System.fetch_env!("ASH_VAULT_KEY_ROOT")

config :my_app, AshVault.KeyProviders.OpenBao,
  address: "http://127.0.0.1:8200",
  token: {:system, "BAO_TOKEN"},   # binary, {:system, "VAR"}, or 0-arity fun
  transit_mount: "transit",
  kv_mount: "ashvault"
```

Never commit tokens. Put them in `config/runtime.exs`.

Against an HA OpenBao, `:address` must reach the active node only (`<release>-active`).
Keep `reuse_connections: false` (the default; every request sends `connection: close`):
pooled connections outlive leader changes and pin the client to a lagging standby, where
a fresh scope's first MAC or encrypt fails. Set it `true` only for a single non-HA node or
servers with `disable_standby_reads = true`. Surface `node_status/0` (`:active` /
`:standby` / `:sealed` / `:uninitialized`) in a boot probe or gauge.

OpenBao HTTP redirects are refused, including Kubernetes login redirects. Configure
the final trusted endpoint directly; `req_options` cannot enable redirect following.
An operation that receives a redirect fails with `ProviderUnavailable` instead of
forwarding its token or service-account JWT.

With stock Transit (the default), both OpenBao providers recheck the scope tombstone after every transit-key create
attempt, including failed responses. A create that races erasure deletes its late key
and confirms absence before returning `:destroyed`; cleanup failures remain errors.
Stop and drain writers before erasure when you need all physical key deletion complete
at the return of `destroy/1`. A client that crashes after sending a create cannot run
its cleanup; retry `destroy/1` after pending requests settle. The tombstone continues
to block access while cleanup is retried.

For server-enforced no-recreation, install the AshVault OpenBao retirement plugin and
set `server_retirement: true` in either provider's configuration. It requires transactional
OpenBao storage (tested with 2.6.2 Raft); stock Transit, an uninitialized plugin, unknown
protocols and ambiguous responses fail closed. Never silently downgrade this setting.
Use `mix ash_vault.openbao.init_retirement PROVIDER` with writers stopped during migration
to import every existing KV tombstone before activation. Key names, versions, stored
envelopes and lookup keys remain unchanged. Once active, each retirement atomically
deletes all key purposes and prevents delayed creation even if the creator dies.
The library also writes the KV tombstone for older clients. Retire through the provider;
direct plugin retirement does not write KV, and needs tombstone export before a downgrade.

## Binary OpenBao scope namespaces

The exporting and native providers have disjoint key names, including for arbitrary
binary scopes. Exporting scopes whose base64url encoding starts with `nx_` use
`ashvault.v2.export.<encoded>`; ordinary text tenant IDs retain their existing names.
Before using such a binary scope, stop writers and run
`mix ash_vault.openbao.migrate_namespace BASE64URL_SCOPE` with the updated OpenBao
plugin and an operator token. The same command provisions fresh scopes in that range.
It preserves data/MAC/lookup keys and every version without exporting keys to the client,
imports historical erasure into the new namespace, and records KV readiness last.
An unprovisioned or ambiguous namespace fails closed; never bypass that by minting keys
manually. `--rollback` requires writers stopped and refuses retired scopes or an occupied
legacy destination. Do not run older application versions during this migration.

After an OpenBao rotation returns `{:rotation_unconfirmed, _}`, check the current
version before retrying. The server may already have rotated. Both OpenBao providers
disable automatic retries for rotation requests.

## Key caching: leave it off

`cache: true` (or `cache: [ttl: ..., max_entries: ...]`) wraps the provider in a TTL cache.
Default is off because a cache turns erasure from immediate into "eventually, within the TTL"
for any destroy that does not go through your vault. If you enable it:

- Add the generated `MyApp.Vault.CachedKeyProvider` to supervision (`child_specs/0` already
  includes it).
- Destroy through `AshVault.destroy_keys!/3` (it evicts synchronously), never by deleting
  keys out of band.
- `cache: true` over `Memory` is refused with a warning (pointless).

`setup/0` and `child_specs/0` follow Cached and AshVaultRustler.KeyProviders.Opaque
from the innermost provider out. For opaque keys, wrap the Cached byte provider in
Opaque. Each read still imports the binary into a fresh handle. A vault-level
`cache:` around Opaque skips caching those handles.

Cache backends must treat the generation returned by `fetch/3` as an opaque token
and require that exact token in `put/6`. Fence both scope eviction and cache lifetime:
a read begun before a cache restart (or while the cache was stopped) must not write
into the replacement instance. The shipped ETS and Rust backends enforce both fences.
The diagnostic `generation/2` eviction counter is not a valid write token.

## Don't

- Don't use `Memory` in production, or `Local` with the root inside the repo/DB volume.
- Don't switch providers at runtime; the vault is resolved at compile time. Two vaults
  (migration) are supported through the `fun/2` vault form on `vault`.
