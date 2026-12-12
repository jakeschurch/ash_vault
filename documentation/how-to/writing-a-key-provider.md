# Writing a key provider

A key provider creates, stores, rotates and destroys keys for each scope.
Keep its storage separate from the application database. Restoring a database
backup must never restore a destroyed key.

Run the shared contract suite in `test/support/key_provider_cases.ex` against
your implementation.

## The contract

```elixir
@type scope :: term()          # always a binary in practice — see below
@type version :: non_neg_integer()
@type key_info :: %{version: version(), key: AshVault.Key.t(), created_at: DateTime.t()}

@callback current_key(scope()) :: {:ok, key_info()} | {:error, term()}
@callback get_key(scope(), version()) ::
            {:ok, AshVault.Key.t()} | {:error, :not_found} | {:error, :destroyed} | {:error, term()}
@callback rotate(scope()) :: {:ok, version()} | {:error, term()}
@callback destroy(scope()) :: :ok | {:error, term()}
@callback key_bytes() :: pos_integer()      # optional, defaults to 32
@callback child_spec(term()) :: Supervisor.child_spec()   # optional, default: no child
@callback setup() :: :ok | {:error, term()}               # optional, default: :ok
```

* `current_key/1` creates version 1 on first use. `rotate/1` on an unused
  scope also creates version 1 and returns `{:ok, 1}`.
* `get_key/2` fetches a specific version. Keep older versions available after
  rotation so you can still decrypt existing rows.
* `destroy/1` records a permanent tombstone and destroys every key for that
  scope. Even if there were no keys, record the tombstone and return `:ok`.
* Reject non-binary scopes with `ArgumentError`.
* `AshVault.KeyProvider.key_bytes/1` defaults to 32 if you omit `key_bytes/0`.

`AshVault.Vault.Runtime` maps provider errors to the following exceptions.

| Your return | What the caller sees |
|---|---|
| `{:error, :destroyed}` | `AshVault.Errors.KeyDestroyed` |
| `{:error, :not_found}` | `AshVault.Errors.KeyNotFound` |
| `{:error, %AshVault.Errors.ProviderForbidden{}}` | `AshVault.Errors.ProviderForbidden` |
| `{:error, anything_else}` | `AshVault.Errors.ProviderUnavailable` |

## Starting up, and being set up

Two optional callbacks let the host app use the same setup code for each provider.

* **`child_spec/1`** adds a process to the supervision tree. `use GenServer`
  and `use Agent` provide it for you. Stateless providers such as
  `AshVault.KeyProviders.OpenBao` can omit it.
* **`setup/0`** handles one-time work such as creating a key directory or
  mounting a secrets engine. Make setup idempotent and run it from a deploy
  step, release command or Mix task. Don't run it on every supervisor start.

Call both through the vault so it can account for any `AshVault.KeyProviders.Cached`
wrapper.

```elixir
children = [MyApp.Repo] ++ MyApp.Vault.child_specs()
:ok = MyApp.Vault.setup()
```

A provider that omits both contributes no children and returns `:ok` from setup.

## Reading your configuration

Read your settings with `AshVault.KeyProvider.config/1`.

```elixir
defp config, do: AshVault.KeyProvider.config(__MODULE__)
```

`config :ash_vault, MyProvider, ...` supplies the defaults.
`config :my_app, MyProvider, ...` overrides them one key at a time.

## Failure modes that matter

### 1. Tombstones must fail closed

After you delete a scope's keys, only the tombstone distinguishes it from
an unused scope. If `current_key/1` creates another version 1, new writes
will succeed while old rows remain unreadable.

**Only create a key when you can confirm the tombstone is absent.** If you
can't tell, return `ProviderUnavailable`.

* `AshVault.KeyProviders.Local` uses `File.stat/1` because `File.exists?/1` returns
  `false` for any failure. Only `:enoent` counts as absence. Permission errors,
  I/O errors and other failures become `ProviderUnavailable`.
* `AshVault.KeyProviders.OpenBao` checks the body as well as the HTTP
  status. A `200` with a map at `"data"` means destroyed. A `404` with
  `"data"` is a soft-deleted tombstone and also counts as destroyed.
  Only a `404` with an empty `"errors"` list and no `"data"` confirms
  absence. An HTML response from a proxy means `ProviderUnavailable`.

**Never provision the tombstone store on a read.** An empty replacement
makes every erased scope look unused. Run `AshVault.KeyProviders.OpenBao.setup/0`
or `mix ash_vault.local.init` as an explicit operator step. OpenBao can
provision a missing mount when writing a tombstone.

For a filesystem store, check the mount before starting. If the volume
is missing, `File.mkdir_p!/1` in `init/1` would create an empty store on
the underlying filesystem. `Local` checks for the operator-created
`.ash_vault_root` marker and refuses to start without it.

```
AshVault.KeyProviders.Local key root /srv/keys exists but holds no .ash_vault_root
sentinel, so it is either uninitialised or not the volume you think it is.

AshVault.KeyProviders.Local never creates its own key root. If it did, a key volume that
failed to mount would be silently replaced by an empty directory on the underlying
filesystem: no tombstones, no key material, and a fresh version 1 minted for every
tenant that was ever crypto-erased.
```

### 2. Ordering: tombstone first, then shred

Write the tombstone before deleting any keys. If a crash interrupts
deletion, the provider will still refuse to serve the keys. Record
`shredded_at` when cleanup finishes so operators can spot an interrupted
deletion.

If you delete the keys first and the tombstone write fails, the next
`current_key/1` can create a different version 1. Old rows still refer
to version 1, so reads would fail with `AshVault.Errors.CiphertextIntegrityFailed`.

### 3. `:destroyed` must never be conflated with `:not_found` or an outage

* Return `:destroyed` only when the tombstone confirms erasure.
* Return `:not_found` for a missing version in a scope with no tombstone.
  Check for a wrong scope or missing key file.
* Report corrupt metadata and outages as `ProviderUnavailable`. An OpenBao
  key request refused with HTTP 403 returns `ProviderForbidden`. Check the
  policy, credentials and address before retrying.

Don't infer success from a message containing "not found". A proxy or a
policy denial can return the same text. If deletion is uncertain, confirm
that the key is absent before returning `:ok`. Keep the tombstone in place
on failure.

Validate `version` before using it in a path. Guard with
`is_integer(version) and version > 0` and return `{:error, :not_found}`
for invalid input.

### 4. `created_at` must never be fabricated

If `created_at` is missing, substituting `DateTime.utc_now()` makes the key
look new on every read. Age-based rotation would never fire. Return an error.

```elixir
{:error, %AshVault.Errors.ProviderUnavailable{reason: :malformed_key_metadata}}
```

`created_at` must be stable across two `current_key/1` calls and must not move backwards
across a `rotate/1`.

### 5. Key size

Return exactly the number of bytes you advertise. Reject a truncated key
file as `ProviderUnavailable` before it reaches the cipher. If a provider
and cipher disagree about key size, `AshVault.Vault.Runtime` raises
`AshVault.Errors.KeySizeMismatch`. Check `key_bytes:` and the provider's
key type.

### 6. Key material must not reach a log

A `GenServer` whose state holds raw keys emits every one of them in a SASL crash report,
straight into your log aggregator and any APM handler attached to it. Implement
`format_status/1`:

```elixir
@impl GenServer
def format_status(status) do
  Map.update(status, :state, nil, fn state -> %{state | keys: :redacted} end)
end
```

## A worked example

This example uses a separate PostgreSQL database for keys. Keep its backups
separate too. The example shows the callback structure. Your storage layer
must also coordinate concurrent operations on the same scope.

```elixir
defmodule MyApp.KeyProviders.Sql do
  @moduledoc """
  Keys in a dedicated PostgreSQL database, separate from the application database.

  The `ash_vault_keys` and `ash_vault_tombstones` tables MUST live in a database that is
  not part of the application database's backup domain. If one restore brings back both,
  crypto-erasure is void.
  """

  @behaviour AshVault.KeyProvider

  alias AshVault.Errors.ProviderUnavailable

  @key_bytes 32

  @impl AshVault.KeyProvider
  def key_bytes, do: @key_bytes

  @impl AshVault.KeyProvider
  def current_key(scope) when is_binary(scope) do
    with :absent <- tombstone(scope) do
      case latest(scope) do
        {:ok, nil} -> mint(scope, 1)
        {:ok, row} -> {:ok, %{version: row.version, key: row.key, created_at: row.created_at}}
        {:error, reason} -> {:error, unavailable(reason)}
      end
    else
      :destroyed -> {:error, :destroyed}
      {:unavailable, reason} -> {:error, unavailable(reason)}
    end
  end

  def current_key(scope), do: raise_non_binary(scope)

  @impl AshVault.KeyProvider
  def get_key(scope, version) when is_binary(scope) and is_integer(version) and version > 0 do
    with :absent <- tombstone(scope) do
      case fetch(scope, version) do
        {:ok, nil} -> {:error, :not_found}
        # Report a truncated key before the cipher tries to authenticate a value.
        {:ok, %{key: key}} when byte_size(key) != @key_bytes ->
          {:error, unavailable({:bad_key_size, byte_size(key)})}

        {:ok, %{key: key}} -> {:ok, key}
        {:error, reason} -> {:error, unavailable(reason)}
      end
    else
      :destroyed -> {:error, :destroyed}
      {:unavailable, reason} -> {:error, unavailable(reason)}
    end
  end

  def get_key(scope, _version) when is_binary(scope), do: {:error, :not_found}
  def get_key(scope, _version), do: raise_non_binary(scope)

  @impl AshVault.KeyProvider
  def rotate(scope) when is_binary(scope) do
    with :absent <- tombstone(scope) do
      case latest(scope) do
        {:ok, nil} -> with {:ok, %{version: v}} <- mint(scope, 1), do: {:ok, v}
        {:ok, row} -> with {:ok, %{version: v}} <- mint(scope, row.version + 1), do: {:ok, v}
        {:error, reason} -> {:error, unavailable(reason)}
      end
    else
      :destroyed -> {:error, :destroyed}
      {:unavailable, reason} -> {:error, unavailable(reason)}
    end
  end

  def rotate(scope), do: raise_non_binary(scope)

  @impl AshVault.KeyProvider
  def destroy(scope) when is_binary(scope) do
    # Record erasure first so a crash can't let current_key/1 mint another version 1.
    with :ok <- write_tombstone(scope),
         :ok <- delete_keys(scope),
         :destroyed <- tombstone(scope) do
      :ok
    else
      {:error, reason} -> {:error, unavailable(reason)}
      other -> {:error, unavailable({:tombstone_unconfirmed, other})}
    end
  end

  def destroy(scope), do: raise_non_binary(scope)

  defp tombstone(scope) do
    case query_tombstone(scope) do
      {:ok, nil} -> :absent
      {:ok, _row} -> :destroyed
      {:error, reason} -> {:unavailable, reason}
    end
  end

  defp mint(scope, version) do
    key = :crypto.strong_rand_bytes(@key_bytes)
    created_at = DateTime.utc_now() |> DateTime.truncate(:second)

    case insert(scope, version, key, created_at) do
      :ok -> {:ok, %{version: version, key: key, created_at: created_at}}
      {:error, reason} -> {:error, unavailable(reason)}
    end
  end

  defp unavailable(reason),
    do: ProviderUnavailable.exception(provider: __MODULE__, reason: reason)

  defp raise_non_binary(scope) do
    raise ArgumentError,
          "#{inspect(__MODULE__)} scopes must be binaries, got: #{AshVault.Scope.describe(scope)}"
  end
end
```

Implement `insert/4`, `latest/1`, `fetch/2`, `delete_keys/1`,
`query_tombstone/1` and `write_tombstone/1` in your storage layer.
Return `{:ok, row_or_nil}`, `:ok` or `{:error, reason}` as appropriate.
Preserve the distinction between a successful query with no rows and a
failed query.

Configure the vault to use your provider.

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: MyApp.KeyProviders.Sql
end
```

## Serving the `:mac` purpose

A scope can hold a second keyring, `:mac`, used by `AshVault.Mac` for `mac!/2` and
`verify_mac!/4` (see [Key purposes and MACs](../topics/key-purposes-and-macs.md)). It is
optional. A provider that only implements the `:data` callbacks keeps encrypting exactly
as before; a vault over it raises `AshVault.Errors.PurposeUnsupported` if asked to MAC,
and refuses to compile if `mac:` is configured explicitly.

To serve it, implement four optional callbacks:

```elixir
@impl AshVault.KeyProvider
def purposes, do: [:data, :mac]

@impl AshVault.KeyProvider
def current_key(scope, :data), do: current_key(scope)
def current_key(scope, :mac), do: ...

@impl AshVault.KeyProvider
def get_key(scope, version, :data), do: get_key(scope, version)
def get_key(scope, version, :mac), do: ...

@impl AshVault.KeyProvider
def rotate(scope, :data), do: rotate(scope)
def rotate(scope, :mac), do: ...
```

Support is read from `purposes/0` and **never inferred from arity**. `Memory` and
`Local` have long exported a `current_key(server, scope)`; a provider with a
same-shaped helper must not be mistaken for one that understands purposes. Callers go
through `AshVault.KeyProvider.current_key/3`, `get_key/4` and `rotate/3`, which route
`:data` to the original callbacks and refuse any purpose `purposes/0` does not list.

Every failure mode above applies to the `:mac` keyring unchanged, plus:

* **Separate key material.** Mint `:mac` keys from fresh randomness at
  `AshVault.KeyProvider.mac_key_bytes/0` (32) bytes, regardless of your data
  `key_bytes/0`. Never reuse or derive from the data key or the lookup key.
* **Name keyrings injectively.** If you store the `:mac` keyring under a name derived
  from the data keyring's (`OpenBao` uses `<data name>.mac`), make sure no scope's MAC
  name can equal another scope's data or lookup name. Use a separator that cannot occur
  in an encoded scope.
* **One tombstone.** `destroy/1` destroys the `:mac` keyring along with everything else,
  and the existing tombstone answers `{:error, :destroyed}` for every purpose. Check it
  first on every `:mac` path, and fail closed exactly as for `:data`.
* **Independent rotation.** Rotating `:mac` never moves `:data`, and the reverse.

## Run the contract suite

`test/support/key_provider_cases.ex` is a `__using__` macro holding the cases every
provider must pass. Copy it into your own project (or depend on AshVault's test support)
and wire it up:

```elixir
defmodule MyApp.KeyProviders.SqlTest do
  use ExUnit.Case, async: true

  use AshVault.Test.Support.KeyProviderCases, setup: &__MODULE__.start_provider/1

  def start_provider(_context) do
    %{
      provider: MyApp.KeyProviders.Sql,
      scope: fn -> "scope_#{System.unique_integer([:positive])}" end
    }
  end
end
```

The setup callback returns `:provider` (a module, or `{module, server}` when the instance
is not default-named), `:scope` (a zero-arity generator of fresh scopes), and optionally
`:key_bytes`.

The cases, and the rule each one pins down:

| Case | Rule |
|---|---|
| first `current_key` mints version 1 | minting is implicit |
| `current_key` is stable across calls | no re-minting |
| different scopes get different keys | scope isolation |
| `rotate` mints v2 and v1 stays fetchable | history is retained |
| `get_key` for an unknown version returns `:not_found` | not `:destroyed` |
| `get_key` on an unknown scope returns `:not_found` | not `:destroyed` |
| `destroy` makes `current_key` and `get_key` both `:destroyed` | tombstone covers both |
| `destroy` is idempotent | re-running is safe |
| `destroy` works on a scope that never had a key | tombstone anyway |
| **a destroyed scope never re-mints** | the central promise |
| **a non-binary scope is rejected identically by every provider** | no `term_to_binary` scope keys |
| `rotate` on a scope that has never been used returns `{:ok, 1}` | consistent with minting |
| a zero, negative or non-integer version is `:not_found` | version is validated, not interpolated |
| **`created_at` is stable across calls and never moves backwards on rotate** | no fabricated timestamps |
| destroying one scope leaves others untouched | erasure is scoped |
| the `:mac` keyring mints, rotates and is fetched like `:data` | same contract per purpose |
| the `:mac` key is never the `:data` key nor the lookup key | keyrings are separate |
| rotating either purpose leaves the other alone | independent rotation |
| `destroy` tombstones `:mac` too, and it never re-mints | one tombstone per scope |

The `:mac` cases run by default; pass `mac: false` to the `use` for a provider that
serves only `:data`.

Add tests specific to your store. For example, `Local` checks that keys and
tombstones survive a restart, corrupt `meta.json` returns `ProviderUnavailable`
and an interrupted destroy can't lead to a fresh version 1.

## Related

* `AshVault.KeyProvider`, `AshVault.KeyProviders.Local`, `AshVault.KeyProviders.OpenBao`
* [Crypto-erasure](../topics/crypto-erasure.md) — what your tombstone is promising
* [Operations](../topics/operations.md) — what operators do with your errors
