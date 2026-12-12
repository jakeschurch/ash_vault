# Rotation

Choose the operation based on what you need to happen to existing rows.

| Operation | What it does | Old rows | Reversible |
|---|---|---|---|
| **Rotation** | Mints a new key version for a scope | keep decrypting, unchanged on disk | n/a — nothing was lost |
| **Re-encryption** | Rewrites rows under the current key version | rewritten, byte-for-byte different | n/a — plaintext preserved |
| **Erasure** | Destroys every key version and tombstones the scope | permanently unreadable | **no** |

For a scheduled key change, rotate. If existing rows need a new key, plan a
re-encryption pass. Before erasing a scope, check for cached keys and backups
of the key store. See [Crypto-erasure](crypto-erasure.md).

## Why old ciphertext keeps decrypting

Every envelope carries the key version that produced it:

```
<<"AV", 1::8, cid_len::8, cipher_id::binary, key_version::32-unsigned-big, ...>>
```

On a read, `AshVault.Vault.Runtime` calls `get_key(scope, env.key_version)`.
The provider keeps the old versions available. One rotation creates version
*n+1* without rewriting or locking any rows, regardless of table size.

`test/acceptance/rotation_test.exs` checks the version in the stored bytes
before and after a rotation.

```elixir
row1 = create!(tenant, "one@example.invalid", "111-11-1111")
assert stored_key_version(row1.id) == 1

assert {:ok, 2} = AshVault.rotate_key!(vault, tenant)
row2 = create!(tenant, "two@example.invalid", "222-22-2222")

assert stored_key_version(row1.id) == 1     # untouched
assert stored_key_version(row2.id) == 2     # new writes use the new version
```

where `stored_key_version/1` is:

```elixir
defp stored_key_version(id) do
  {:ok, %{key_version: version}} = Envelope.decode(raw_blob(id))
  version
end
```

Both rows still read back their plaintext through `Ash.read/2`.

## What rotation actually buys you

A leaked key can still decrypt every row written under that version. New
writes using the next version are outside its reach. You can schedule periodic
rotation without rewriting the database.

If a key leaks, rotate it, identify which rows and backups it could open and
plan to re-encrypt affected data. Rotation alone leaves all previous versions
available. To make a scope unreadable, see [crypto-erasure](crypto-erasure.md).

## Running a rotation

```
mix ash_vault.rotate MyApp.Accounts.Organization --tenant acme
```

```
ash_vault.rotate=done resource=MyApp.Accounts.Organization tenant=acme scope=acme \
  vault=MyApp.Vault provider=AshVault.KeyProviders.OpenBao old_version=2 new_version=3
Rotated MyApp.Vault scope acme: key version 2 -> 3.
```

Across every tenant, non-interactively, from a deploy script:

```
mix ash_vault.rotate MyApp.Accounts.Organization \
  --all-tenants MyApp.Accounts.list_tenant_ids/0 --yes
```

`--all-tenants` takes a string naming a zero-arity function (`Module.function` plus
`/0`) that returns a list of tenants. For a
`scope :global` resource, pass neither flag:

```
mix ash_vault.rotate MyApp.Notes
```

From code:

```elixir
{:ok, 3} = AshVault.rotate_key!(MyApp.Vault, "acme")
```

Or as a generic action on the scope-owning resource, which runs through ordinary Ash
policies and actors:

```elixir
MyApp.Accounts.Organization
|> Ash.ActionInput.for_action(:rotate_key, %{}, tenant: org, actor: admin)
|> Ash.run_action!()
#=> {:ok, 3}
```

Rotating a **destroyed** scope is an error and exits non-zero. The tombstone is permanent,
and re-minting would turn crypto-erasure into silent data loss:

```
** (Mix) scope acme has been destroyed; its keys can never be re-minted.
```

Rotating a scope that has never been used mints version 1 and returns `{:ok, 1}` — the
same thing `current_key/1` would have done on first write.

Check the current version without creating a key. If OpenBao didn't confirm
the rotation, do this before retrying. The server may have committed the
request even if the response never arrived.

```
mix ash_vault.key_info MyApp.Accounts.Organization --tenant acme
```

```
ash_vault.key_info=scope resource=MyApp.Accounts.Organization tenant=acme scope=acme \
  vault=MyApp.Vault provider=AshVault.KeyProviders.OpenBao key_name=ashvault_YWNtZQ \
  status=active version=3 created_at=2026-02-01T10:12:00Z versions=1,2,3
MyApp.Vault: scope acme is active at key version 3 (3 version(s) retained).
```

`versions=1,2,3` is the retained history — the versions old rows can still be opened with.

## Automatic rotation: the policy

A vault's `:rotation_policy` can opt into opportunistic rotation on write. The default,
`AshVault.RotationPolicies.Manual`, never does:

```elixir
%AshVault.RotationPolicy{strategy: :manual, max_age: nil, rotate_on_write?: false}
```

`AshVault.Vault.Runtime` consults it on every encrypt, and rotates only when **both** the
master switch and the schedule agree:

```elixir
if policy.rotate_on_write? and RotationPolicy.due?(policy, key_info) do
  rotate_best_effort(key_info, scope, ctx, opts)
else
  key_info
end
```

`AshVault.RotationPolicy.due?/3` is:

* `:manual` and `:provider` → never due. Rotation is driven from outside — a mix task, a
  scheduled job, or the key store's own schedule.
* `:age` with a `max_age` (an `Elixir.Duration`) → due once `key_info.created_at` is older
  than `now - max_age`.

### Rotation never fails a write

**A destroyed scope always fails the write.** If rotation or the subsequent
key fetch returns `{:error, :destroyed}`, the vault raises
`AshVault.Errors.KeyDestroyed`. Falling back to a destroyed key would leave
you with an unreadable row.

For other errors during opportunistic rotation, the vault logs a warning and
uses the key it already fetched. The log identifies the scope by a fingerprint
so you can correlate failures without logging the tenant ID.

```
AshVault: key rotation for scope sha256:822b33ad87c1 failed (:timeout); continuing with the existing
key for MyApp.Accounts.User.email
```

### The timestamp has to be real

An `:age` policy needs the key's original `created_at`. If a provider uses
`DateTime.utc_now()` whenever metadata is missing, the key never appears old
enough to rotate. The shared provider tests check that `created_at` stays
stable across calls and never moves backwards after rotation.

### Prefer a scheduled task

A scheduled job with the default `:manual` policy keeps rotation off the write
path and gives you an audit trail. A quarterly job is one option. If the timing
depends on the data itself, see
[Writing a rotation policy](../how-to/writing-a-rotation-policy.md).

## Re-encryption

AshVault has no `mix ash_vault.reencrypt` task. To move existing values to the
current key and cipher, load each field and write its value back. Run this
example only in a trusted maintenance context. It disables authorization and
can overwrite a concurrent edit, so pause writers first.

```elixir
MyApp.Accounts.User
|> Ash.Query.load([:email, :ssn])
|> Ash.stream!(tenant: "acme", authorize?: false, batch_size: 500)
|> Enum.each(fn user ->
  user
  |> Ash.Changeset.for_update(:update, %{email: user.email, ssn: user.ssn},
    tenant: "acme",
    authorize?: false
  )
  |> Ash.update!()
end)
```

Plan for the cost and side effects of a full rewrite.

* Each value needs decryption and encryption. The number of key provider
  calls depends on your provider and cache. Batch and rate-limit the work.
* The resource runs its usual changes, validations and notifiers.
* To resume after an interruption, record progress or check the stored
  envelope's `key_version` if you're moving to a newer key.
* Fresh ciphertext generates WAL traffic. Watch replication lag.

Re-encrypt when you change ciphers, plan to retire old key versions or need
to replace a compromised key. Routine rotation leaves existing rows alone.

## Retiring old key versions

Providers retain every version, forever, by default. A version can only be dropped once no
row references it — which, in practice, means after a full re-encryption pass. AshVault
does not do this for you, and does not track which versions are still in use. If you need
that number, decode the column:

```elixir
MyApp.Repo.query!("SELECT encrypted_email FROM users WHERE encrypted_email IS NOT NULL")
|> Map.fetch!(:rows)
|> Enum.map(fn [blob] ->
  {:ok, %{key_version: version}} = AshVault.Envelope.decode(blob)
  version
end)
|> Enum.frequencies()
#=> %{1 => 4210, 2 => 88_301, 3 => 12}
```

Count references in backups as well as live rows. Removing an old key version
makes every backup that still needs it partly unreadable. Treat that decision
as [erasure](crypto-erasure.md).

## Related

* [Crypto-erasure](crypto-erasure.md) — the irreversible one
* [Writing a rotation policy](../how-to/writing-a-rotation-policy.md)
* [Operations](operations.md) — `mix ash_vault.rotate`, `mix ash_vault.key_info`
* `AshVault.RotationPolicy`, `AshVault.Envelope.V1`
