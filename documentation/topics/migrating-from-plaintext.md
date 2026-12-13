# Migrating from plaintext

Schedule a **maintenance window** to migrate `users.email`. Pause application
traffic, background jobs and any other readers or writers before you rename
the column. Keep them paused through verification. The old application expects
`email`, and the new one can't read rows that still lack ciphertext.

Adding `encrypted_email` is an ordinary Ash/Ecto schema migration. You only
need keys when you run the backfill and verify the data. Run those steps with
your application and key provider available.

## Before you start

* Check that `mix ash_vault.key_info` works for each tenant you're migrating.
* Decide which scope to use. Changing it later requires re-encrypting the data.
* Take a backup before the migration. That backup contains plaintext. Dropping
  the old column in step 6 and destroying encryption keys can't erase plaintext
  from older backups. Include those backups in your retention plan.

## Step 1 — Expand

Rename the plaintext column out of the way and add the ciphertext column. One migration,
no keys:

```elixir
defmodule MyApp.Repo.Migrations.ExpandUserEmail do
  use Ecto.Migration

  def change do
    rename table(:users), :email, to: :legacy_email
    alter table(:users), do: add(:encrypted_email, :binary)
  end
end
```

The rename is what makes the rest work. The AshVault transformer *removes* the `:email`
attribute and replaces it with a calculation, so `:email` and a plaintext `email` column
cannot coexist — and `mix ash_vault.backfill` refuses a source that is the ciphertext
attribute. The plaintext has to live under a different name until you drop it.

> If you would rather not rename, the alternative is to encrypt under a *new* field name
> (`encrypt :email_v2, backfill_from: :email`) and rename the field in your application
> code instead. Same tradeoffs, different place to do the renaming. Everything below
> assumes the rename.

Run the migration only after the old application has stopped using the table.
If `email` was required, allow NULL in `legacy_email` before new inserts can resume.

## Step 2 — Deploy the transitional resource

Now put the field under `ash_vault`, alongside the surviving plaintext attribute:

```elixir
defmodule MyApp.Accounts.User do
  use Ash.Resource,
    domain: MyApp.Accounts,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshVault]

  postgres do
    table "users"
    repo MyApp.Repo
  end

  multitenancy do
    strategy :attribute
    attribute :org_id
  end

  ash_vault do
    vault MyApp.Vault
    scope :tenant

    encrypt :email, backfill_from: :legacy_email
  end

  attributes do
    uuid_primary_key :id
    attribute :org_id, :string, allow_nil?: false
    attribute :legacy_email, :string, sensitive?: true
    attribute :email, :string, public?: true
  end

  actions do
    default_accept :*
    defaults [:read, :destroy, create: :*]

    update :update do
      primary? true
      require_atomic? false
    end
  end
end
```

`backfill_from: :legacy_email` records the source in the resource, so
`mix ash_vault.backfill` and `mix ash_vault.verify` do not need `--from`. The verifier
checks it names an attribute that still exists.

Here `org_id` is a string such as `acme`. Match your actual column type.
`scope :tenant` selects the encryption key. The Ash multitenancy strategy
restricts which rows the task reads. Check that each tenant sees only its
own rows before running `--all-tenants`.

Run the migration tasks with this resource while regular traffic stays paused.
The `:email` calculation reads only `encrypted_email` and returns nil on unfilled
rows. New values written through `:email` leave the plaintext copy stale.

## Step 3 — Backfill

```
mix ash_vault.backfill MyApp.Accounts.User email --tenant acme
```

```
Encrypt MyApp.Accounts.User.email for 1 tenant(s)? [Yn] y
ash_vault.backfill=start resource=MyApp.Accounts.User field=email source=legacy_email \
  tenant=acme scope=acme vault=MyApp.Vault provider=AshVault.KeyProviders.OpenBao \
  key=v1 rows=2000 batch_size=500 dry_run=false
batch=1 rows=500 done=500 skipped=0 remaining=1500 rate=812.3 eta_s=1.8 elapsed_s=0.62 last_pk=...
batch=2 rows=500 done=1000 skipped=0 remaining=1000 rate=830.1 eta_s=1.2 elapsed_s=1.20 last_pk=...
batch=3 rows=500 done=1500 skipped=0 remaining=500 rate=835.7 eta_s=0.6 elapsed_s=1.79 last_pk=...
batch=4 rows=500 done=2000 skipped=0 remaining=0 rate=838.2 eta_s=0.0 elapsed_s=2.38 last_pk=...
ash_vault.backfill=done rows=2000 done=2000 skipped=0 batches=4 elapsed_s=2.38
Backfilled 2000 row(s) of MyApp.Accounts.User.email for tenant acme in 4 batch(es) (2.38s).
```

Every flag:

```
mix ash_vault.backfill RESOURCE FIELD [options]

  --from ATTR          plaintext source attribute (default: the field's `backfill_from`)
  --batch-size N       positive number of rows per committed transaction (default 500)
  --tenant TENANT      required when the key scope is `:tenant`
  --all-tenants MFA    zero-arity Module.function/0 listing tenants
  --domain MODULE      Ash domain (inferred from `:ash_domains` when omitted)
  --action NAME        update action to write with (default: the primary update action;
                       it must be `require_atomic? false`)
  --lookup             populate `<field>_lookup` tokens for rows that ALREADY hold
                       ciphertext (see "Searchable fields" below); not part of an
                       ordinary backfill
  --verify             decrypt a sample and compare to the plaintext column — and, for a
                       `searchable?` field, recompute and compare its `<field>_lookup`
                       token without updating rows
  --dry-run            report what would be done; write nothing
  --resume-from ID     start after this primary key (one tenant only)
  --sample N           rows to check in `--verify` mode (`0` checks every row)
  --yes                skip the confirmation prompt
```

Across every tenant:

```
mix ash_vault.backfill MyApp.Accounts.User email \
  --all-tenants MyApp.Accounts.list_tenant_ids/0 --batch-size 1000 --yes
```

If a tenant fails, the task stops and names it. Resume that tenant with
`--tenant` and `--resume-from`. Then run `--all-tenants` again. Completed
tenants take one scan and no writes.

The task rejects `--all-tenants` with `--resume-from`. The cursor is a primary
key within one tenant. Applying it to every tenant could skip unencrypted
rows while reporting zero remaining.

### What it guarantees

* **You can rerun the task without a state file.** Each page selects rows
  where `encrypted_email IS NULL`, ordered by primary key (`pk > last_seen`).
  Rows already encrypted drop out of the next run. The tests compare ciphertext
  bytes across runs to catch an accidental rewrite with a fresh nonce.
* **Each batch runs in its own transaction.** Earlier batches stay committed
  if a later one fails.
* **Each write is conditional.** The source must still match the selected value and
  the target must still be NULL. In lookup mode the source is the ciphertext. If a
  row changed, other rows in the batch may have committed. The task reports a conflict
  without advancing the cursor. Stop the competing writer and retry the batch.
* **Searchable fields get both columns.** `AshVault.write_attributes/4` writes
  ciphertext and, for a searchable field, the `<field>_lookup` token. Without
  the token the row would decrypt but disappear from equality searches.
  `Ash.bulk_update/4` returns primary keys so the task can detect skipped rows.
* **Ordinary reads can decrypt the result.** The backfill builds a changeset
  over each record and calls `AshVault.Context.Builder.from_changeset/3` with
  the original field name. That produces the same associated data as a normal
  write.
* **The provider is checked before the first batch.** If it's unreachable,
  the task stops with `ProviderUnavailable` before writing anything.

If the provider goes away mid-run, the task stops at a batch boundary and prints the exact
command to resume:

```
Stopped after 1000 row(s) in completed batches. Check for concurrent writes.
Resume with:

    mix ash_vault.backfill MyApp.Accounts.User email --batch-size 500 --tenant acme --resume-from 4a1f...
```

Use `--resume-from` to skip the batches that already committed. If you lost the
cursor, rerun the original command. The `IS NULL` filter skips completed rows.

### Searchable fields

A field declared `searchable?: true` has a second column, `<field>_lookup`: a
deterministic HMAC of the normalized value, which is what
`AshVault.Query.filter_by/4`, the generated `by_<field>` read action and any
`unique?: true` identity actually match on.

**Nothing extra to do.** Back-filling such a field writes the ciphertext and the token in
the same batch, and `mix ash_vault.verify` checks both. A row with ciphertext and a NULL
token is not "partly migrated" — it is invisible: `filter_by` returns `[]`, the
`by_<field>` action finds nothing, and a `unique?: true` constraint over the token column
is not enforced, so duplicates get in.

One consequence worth stating outright, because it is visible in the data:

> #### `normalize:` is lossy on the ciphertext too {: .warning}
>
> AshVault normalizes **once** and encrypts *that* value, so the stored plaintext and the
> stored token always agree about what the row holds. Under
> `normalize: :downcase_trim`, a `legacy_email` of `" Jake@Example.COM "` back-fills to a
> ciphertext that decrypts to `"jake@example.com"`. That is the same thing an ordinary
> write does; the backfill is deliberately not a special case. If the original spelling
> matters to you, keep it in its own column — do not rely on the encrypted one to
> preserve it.
>
> `mix ash_vault.verify` knows this: it normalizes the plaintext column before comparing,
> so a correctly back-filled row is not reported as a `value_mismatch`.

#### `--lookup`

`--lookup` fills **missing** tokens after adding `searchable?: true` to a field
that was already encrypted. It skips populated tokens, including stale ones.
[Changing a lookup key](searchable-fields.md#changing-a-lookup-key) requires a
separate coordinated rebuild.

```
mix ash_vault.backfill MyApp.Accounts.User email --tenant acme --lookup
```

It reads, decrypts, normalizes, hashes and writes **only** the token column; the
ciphertext is never rewritten. Like the ciphertext backfill it is idempotent and
resumable with no state file — it selects only rows whose token `IS NULL` and whose
ciphertext `IS NOT NULL`.

Run `--verify` separately while the source column exists. It checks the token column,
reporting `lookup_missing` for an absent required token and `lookup_mismatch` for an
unexpected token.

It also **cannot repair a changed `normalize:`**. Changing `normalize:` on a populated
column makes the ciphertext and the token disagree, and hashing the newly normalized
value would leave those rows findable under one spelling and readable as another. The
task detects that, names the row and aborts. Reconciling the two requires re-encrypting,
and after Step 6 there is no plaintext column left to re-encrypt from.

### Nil sources

When the field is `encrypt_nil?: false`, a `nil` source legitimately stores SQL NULL — so
those rows would match the `IS NULL` filter forever. They are excluded with
`source IS NOT NULL`. An explicit clear through the encrypted field also clears
the declared `backfill_from` source. That source must allow NULL. A source passed
only as `--from` is unknown to ordinary writes, so never rerun such a migration
after writes resume without first reconciling clears. For rows cleared on earlier
versions, reconcile the legacy source before running the new backfill.

### Dry run first

```
mix ash_vault.backfill MyApp.Accounts.User email --tenant acme --dry-run
```

Writes nothing, and specifically does not mint key material — an unused scope reports
`key=not_minted` rather than being created.

## Step 4 — Verify

```
mix ash_vault.verify MyApp.Accounts.User email --tenant acme
```

```
ash_vault.verify=result resource=MyApp.Accounts.User field=email tenant=acme rows=2000 checked=200 mismatches=0
Verified 200 of 2000 row(s) of MyApp.Accounts.User.email: no mismatches.
```

The default sample covers 10% of the table rounded down, capped at 1,000 rows.
The first and last rows are always included, even for `--sample 1`.
`--sample 0` checks every row. Negative sizes are rejected. Verification leaves
database rows unchanged. Recomputing a token can create a missing lookup key.

For a `searchable?: true` field it also recomputes the `<field>_lookup` token from the
value it just decrypted — the same computation a query does — and compares it to the
stored one.

Exit status is non-zero on the first tenant with any mismatch, and the summary names the
offending primary keys with a reason:

| reason | what it means |
| --- | --- |
| `not_backfilled` | the encrypted column is still NULL |
| `value_mismatch` | it decrypts, to something other than the (normalized) plaintext column |
| `normalization_failed` | a searchable value could not be normalized or compared |
| `decrypt_failed` | it does not decrypt at all |
| `lookup_missing` | `searchable?` field, ciphertext present, token NULL — the row is invisible to `filter_by` |
| `lookup_mismatch` | the stored token is not the one a lookup computes for this value |

Run `--sample 0` for every tenant before resuming traffic. Investigate every mismatch.

## Step 5 — Cut over

Move every reader and writer onto `:email`. Delete any code still touching
`legacy_email`. Make sure background jobs, exports, admin tooling and reports go through
`Ash.Query.load([:email])` with a tenant.

> #### This is the point of no return for that attribute {: .error}
>
> Once the attribute lives under `ash_vault` and nothing writes the plaintext column any
> more, the ciphertext is the only copy of the data. There is **no decrypt-back mode** in
> v1 and no `mix ash_vault.decrypt`. Do this only after a clean `--verify`, and only when
> you are confident the key provider is production-ready — because from here on, losing
> the key store means losing the data.
>
> Before resuming traffic, you can revert the resource and rename the original column
> back. After writes resume, the plaintext can be stale. A rollback then requires
> reconciling all intervening writes first.

Resume traffic only once all clients use the encrypted field and verification passed.

Watch for a while. Specifically watch for `MissingScope` from anything that reads or writes
without a tenant — background jobs and mix tasks are the usual offenders, and they will not
have shown up in your test suite.

## Step 6 — Contract

When you are sure, drop the plaintext column:

```elixir
defmodule MyApp.Repo.Migrations.ContractUserEmail do
  use Ecto.Migration

  def change do
    alter table(:users), do: remove(:legacy_email, :string)
  end
end
```

Remove `backfill_from: :legacy_email` and the `legacy_email` attribute from the resource in
the same deploy.

Then remember: every database backup taken before this migration still contains the
plaintext. Crypto-erasure cannot reach them, because those rows were never encrypted. If
making historical plaintext unrecoverable is the goal, age those backups out on a schedule
you actually enforce, and record the date after which backups contain only ciphertext.

## If something goes wrong

**The backfill says the field is not configured.**

```
MyApp.Accounts.User.email is not configured under `ash_vault`. Add `encrypt :email` to
the resource's `ash_vault` section. Known encrypted fields: [:ssn]
```

Step 2 has not been deployed, or the field name is wrong.

**The backfill has no source.**

```
no plaintext source for MyApp.Accounts.User.email. Pass `--from ATTR`, or declare
`encrypt :email, backfill_from: :legacy_email`.
```

**The provider is unreachable.** Fix the connection and rerun the task. If the
initial check failed, no rows were written. If the provider went down during
the run, resume after the last completed batch.

**Verification fails on some rows.** Keep traffic paused and preserve both copies.
Determine which value is current from the write history before repairing the row.
Never clear ciphertext just to force another backfill. Reconcile the affected rows,
then run full verification again before proceeding.

**A read after cut-over raises `MissingScope`.** Something is reading without a tenant. See
[Tenant-scoped encryption](tenant-scoped-encryption.md).

## Related

* [Operations](operations.md) — the full mix task reference and error taxonomy
* [Getting started](../tutorials/getting-started.md) — the greenfield path
* `AshVault.Backfill` — the engine, callable from a release without Mix
