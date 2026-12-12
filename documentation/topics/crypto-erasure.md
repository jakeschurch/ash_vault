# Crypto-erasure

Destroying a scope's keys makes its encrypted fields unreadable in the live
database and in older backups. This depends on keeping keys out of database
backups and accounting for any copies of the keys.

## The problem it solves

You delete a customer's rows. Six weeks later you need to restore a backup taken
before the deletion. The restore brings the rows back.

If you encrypted those fields and destroyed the customer's keys, the restored
rows still contain ciphertext. A database restore alone can't decrypt it.

## What destroying keys guarantees

Call `AshVault.destroy_keys!(vault, scope)` or run `mix ash_vault.destroy_keys`.
The provider records a **tombstone** and destroys every key version for that scope.
If you cache keys, [check eviction](threat-model.md#key-caching) before treating
erasure as complete.

1. Encrypted fields in the scope become unreadable across all resources. This
   includes copies in snapshots, WAL archives, logical dumps and replicas.
2. Loading an encrypted field through `Ash.read/2` returns an error containing
   `AshVault.Errors.KeyDestroyed`. The provider checks the tombstone before
   decryption, so you can distinguish erasure from `CiphertextIntegrityFailed`.
3. The tombstone prevents a later write from recreating the scope.
4. Restoring PostgreSQL leaves the tombstone in place.
   `test/acceptance/backup_restore_test.exs` checks this with `pg_dump` and
   `psql`, once with OpenBao and once with a `Local` root outside the backup.
5. Other scopes still decrypt normally, even in the same tables after a restore.

## What it does not guarantee

**Plaintext copies survive.** Before you promise deletion, check where your
application sends decrypted values. Common places include

* logs, exception reports and APM traces that captured parameters or structs,
* analytics pipelines, data warehouses and CDC streams fed from the app layer,
* external integrations — email, billing, support tooling — that legitimately received
  plaintext,
* caches and search indexes built from decrypted values.

AshVault removes plaintext from `changeset.arguments` and `changeset.params`.
It also marks the backing attribute and action argument `sensitive?: true` to
reduce accidental disclosure through `inspect`. You still need to handle any
copies your application makes.

**Metadata survives.** Row counts, timestamps, foreign keys and ciphertext
lengths remain visible. AshVault doesn't pad values. If the length of a value
is sensitive, pad it before encryption.

**It does not erase the bytes from the media.** `AshVault.KeyProviders.Local` overwrites
each key file with random bytes before unlinking, and that is best-effort only. On
copy-on-write and log-structured filesystems — btrfs, ZFS, APFS, any SSD behind an FTL,
any snapshotted or thinly-provisioned volume — the overwrite is written *elsewhere* and
the original blocks survive until they are reclaimed, if ever. Treat the tombstone and the
AEAD as the mechanism that makes data unreadable, not the overwrite. If you need
media-level erasure, use full-disk encryption and destroy the volume key.

**A key backup can undo erasure.** Restoring the key store to a point before
destruction can restore access to the data. Keeping no key backups means a lost
key store can make the entire database's encrypted fields unreadable.

Set a retention policy for key backups, document how long recovery remains
possible and test the restore.

**It does not defend against a compromised application.** Plaintext exists in the BEAM
whenever a value is encrypted or decrypted, and an attacker with code execution can
request keys exactly as your app does. See the [threat model](threat-model.md).

## The tombstone, and why it must fail closed

Destroying key material leaves the scope **absent** in the provider. Absent is
indistinguishable from never-used. And `current_key/1` mints on first use.

So a provider that reads "no key here" and mints a fresh version 1 has *resurrected* the
erased subject. What follows is worse than not erasing at all:

* the subject looks brand new and starts writing rows under the new key,
* every pre-existing row carries `key_version: 1`, so `get_key(scope, 1)` returns the
  **new** v1 key,
* the tag check fails, and the operator is told `AshVault.Errors.CiphertextIntegrityFailed` —
  *your data was tampered with* — for an erasure the system performed on itself,
* and nothing anywhere records that a destroy was ever attempted.

Silent, total, undetectable data loss, reported as an attack.

A tombstone is a positive record that this scope was deliberately destroyed. Every
built-in provider checks it **first**, before touching key material, on `current_key/1`,
`get_key/2` and `rotate/1` alike, and returns `{:error, :destroyed}` forever.

The tombstone read **fails closed**. A read that cannot complete is never answered with
"not destroyed":

* `Local` uses `File.stat/1`, not `File.exists?/1` — the latter returns `false` for *any*
  failure (`:eacces` on a mode-000 parent, `:eio` on a failing disk, `:estale` on NFS,
  `:eloop`). Only a positive `:enoent` counts as absence; anything else is
  `ProviderUnavailable`.
* `Local` honours a tombstone on **presence alone** — its contents are never parsed to
  decide destruction, so a truncated or unreadable tombstone still means destroyed.
* `OpenBao` requires a positive identification of the response body in both directions:
  `200` means destroyed only with a map at `"data"`; `404` means absent only with an
  `"errors"` key holding an empty list. An HTML error page from an ingress mid-reload is
  `ProviderUnavailable`, and a `403` is `ProviderForbidden`. Neither is "not destroyed".
* `OpenBao` never creates the KV mount that holds tombstones on a **read** path. A
  missing mount answers `404 "no handler for route ..."`, status-identical to "no
  tombstone here"; mounting it and retrying would find an empty store and report every
  destroyed scope as intact. Mounting is an explicit operator step
  (`AshVault.KeyProviders.OpenBao.setup/0`). The tombstone *write* may still mount on
  demand — creating the store in order to record an erasure cannot lose one.
* `Local` never creates its own key root, for the same reason at the filesystem level: an
  unmounted key volume would otherwise be replaced by an empty directory with no
  tombstones in it. It requires an operator-created `.ash_vault_root` sentinel
  (`mix ash_vault.local.init`) and refuses to start without it.

### Ordering: tombstone first, then shred

`destroy/1` writes the tombstone **before** destroying key material, and fsyncs it. The
reverse order leaves a window — ENOSPC, EACCES, a read-only remount, a process crash — in
which the scope has no keys *and* no tombstone, which is exactly the resurrection scenario
above. Tombstone-first fails safe: the worst case is a scope marked destroyed whose key
files linger, and the provider refuses to serve them anyway.

`Local` rewrites the tombstone with a `shredded_at` once the shred completes, so an
interrupted destroy is visible to an operator.

### Writes racing a destroy

If the provider returns `{:error, :destroyed}` during rotation on write,
`AshVault.Vault.Runtime` raises `AshVault.Errors.KeyDestroyed`. Falling back to
the previous key would let the write succeed with unreadable ciphertext.

With stock Transit (the default), both OpenBao providers recheck the scope tombstone after attempting to create a
transit key. A create request can be delayed until after `destroy/1` has already finished
deleting keys. When its recheck observes the tombstone, the creator deletes that late
key, confirms absence, and returns `:destroyed` without exporting it or returning a
handle. This covers data keys, MAC keys, and the exportable provider's lookup keys,
including first-use rotation. Failed create responses are rechecked too: the server may
have committed a request whose response was lost. Cleanup failures remain errors and a
repeated `destroy/1` resumes deletion.

These HTTP operations are not one server-side transaction. Stop new writes and drain
in-flight requests before erasing a scope if physical deletion must be complete when
`destroy/1` returns. A creator that crashes after sending its request cannot perform its
recheck; retry destruction after outstanding requests have settled. The persistent
tombstone continues to block provider access throughout cleanup.

Opt into `server_retirement: true` with the AshVault OpenBao plugin to remove that
client-crash window. Every supported key operation checks permanent retirement markers
inside a server storage transaction. Retirement writes those markers and deletes all
data, MAC and lookup key versions in one transaction; a concurrent creator either
commits before retirement and is deleted, or its transaction cannot commit afterwards.
Successful destruction needs no creator cleanup or per-scope writer drain. An outage,
unsupported backend or uncertain commit remains `ProviderUnavailable`; retry destruction
until confirmed. This does not recall keys already exported or responses already in
flight, remove application caches, or erase historical OpenBao snapshots and Raft logs.
See [installation and migration](../how-to/openbao-in-kubernetes.md#server-enforced-retirement).

## Running it

```
mix ash_vault.destroy_keys MyApp.Accounts.Organization --tenant acme
```

The task prints what is about to become undecryptable — every `resource.field` in the
project that encrypts with this vault under this scope — the current key version, and the
versions to be destroyed. Then:

```
ash_vault.destroy_keys=target resource=MyApp.Accounts.Organization tenant=acme scope=acme \
  vault=MyApp.Vault provider=AshVault.KeyProviders.OpenBao status=active version=3 versions=1,2,3 fields=4
undecryptable=MyApp.Accounts.User.email
undecryptable=MyApp.Accounts.User.ssn
undecryptable=MyApp.Accounts.Contact.phone
undecryptable=MyApp.Accounts.Organization.tax_id

!! IRREVERSIBLE CRYPTOGRAPHIC ERASURE !!
About to destroy every key version (1, 2, 3) for scope acme in MyApp.Vault.

4 field(s) across 3 resource(s) will become permanently undecryptable. This cannot be undone.

Type the scope back to confirm (acme):
```

`--yes` does **not** skip that prompt, and there is deliberately no `--force`: a deploy
script cannot destroy a tenant's data by passing one more flag. In `MIX_ENV=prod` the task
additionally refuses to run unless `MIX_ENV` was passed explicitly or
`--i-know-what-this-does` is given.

Afterwards the tombstone is re-read from the provider. If it does not answer
`{:error, :destroyed}`, the task exits non-zero rather than claiming an erasure that did
not happen:

```
The provider did not confirm a tombstone for scope acme.

It answered {:ok, %{...}} where `{:error, :destroyed}` was expected, so the
erasure cannot be reported as complete. Investigate AshVault.KeyProviders.OpenBao before
assuming this scope is erased.
```

On success:

```
ash_vault.destroy_keys=done scope=acme versions_destroyed=3 tombstone=confirmed
DESTROYED MyApp.Vault scope acme: 3 key version(s), 4 field(s) across 3 resource(s).
```

Destroying an already-destroyed scope prints `status=already_destroyed` and exits 0 —
there is nothing left to lose, so there is no prompt. Destroying a scope that was never
used exits non-zero: nothing has ever been encrypted under it, and asking to erase it
probably means the scope key is wrong.

From code, without Mix:

```elixir
:ok = AshVault.destroy_keys!(MyApp.Vault, "acme")
```

Or as a generic action on the resource that owns the scope, so it runs through ordinary
Ash policies and actors:

```elixir
ash_vault do
  vault MyApp.Vault
  scope_owner? true

  key_lifecycle do
    rotate :rotate_key
    destroy :destroy_keys
  end
end
```

```elixir
MyApp.Accounts.Organization
|> Ash.ActionInput.for_action(:destroy_keys, %{}, tenant: org, actor: admin)
|> Ash.run_action!()
```

`key_lifecycle` is only permitted on a `scope_owner? true` resource. Rotation and erasure
act on a whole key scope, so they belong on the resource that *owns* the scope — your
tenant or organization — not on every resource that happens to have encrypted fields. The
verifier says so:

```
`key_lifecycle` requires `scope_owner? true`.

Key rotation and cryptographic erasure act on a whole key scope, so they belong on
the resource that *owns* the scope — your tenant or organization — not on every
resource that happens to have encrypted fields.
```

## Operational checklist

Use this checklist before relying on crypto-erasure in production.

- [ ] **Separate the key store from the database.** Give it its own credentials.
      A second database covered by the same `pg_dumpall` won't work.
- [ ] **Exclude keys from database backups.** Check volume snapshots as well as
      logical dumps. One restore must never bring back both the data and the keys.
- [ ] **Document key backup retention.** Account for the risks of losing the
      key store and of retaining copies of erased keys. Test key recovery.
- [ ] **Test a database restore.** Write data for two scopes, back up the
      database, destroy one scope and restore the database. Confirm you get
      `KeyDestroyed` for that scope and can still decrypt the other. See
      `test/acceptance/backup_restore_test.exs`.
- [ ] **Check the Local mount.** Initialize the root with `mix ash_vault.local.init`.
      Confirm the sentinel exists, the mode is `0700` and the volume mounts at
      boot. Test that the provider refuses to start without the mount.
- [ ] **Check OpenBao access.** For the exporting provider, create the KV mount
      with `AshVault.KeyProviders.OpenBao.setup/0` and restrict Transit and
      `transit/export` access to the application.
- [ ] **Set up separate alerts.** Distinguish a confirmed `KeyDestroyed` from
      a provider outage (`ProviderUnavailable`) and an integrity failure
      (`CiphertextIntegrityFailed`). For `ProviderForbidden`, check the policy,
      token and address. See [Operations](operations.md).
- [ ] **Trace plaintext copies.** Include logs, warehouses, CDC, integrations,
      caches and search indexes in the deletion runbook.
- [ ] **Record the scope, time and requester.** `mix ash_vault.key_info`
      confirms destruction but can't tell you who requested it.
- [ ] **Check for cached keys.** Caching is off by default. If you enable it,
      destroy keys through the running vault and confirm eviction on connected
      nodes. Account for disconnected nodes and out-of-band deletions in your
      [cache expiry window](threat-model.md#key-caching).

## Related

* [Threat model](threat-model.md) — what this does and does not defend against
* [Rotation](rotation.md) — rotation is not erasure, and does not make data unreadable
* [Operations](operations.md) — the mix tasks and the error taxonomy
* [Writing a key provider](../how-to/writing-a-key-provider.md) — if you implement the
  tombstone yourself
