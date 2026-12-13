# Migrating an existing plaintext column

**Schedule a maintenance window.** Pause affected readers, writers and jobs before
renaming the column. Keep them paused through full verification. The backfill needs the
app runtime and a reachable provider.

## 1. Expand (ordinary migration)

`encrypt :email` replaces the attribute with a calculation. Rename the original
column so the resource can still read it during backfill, then add the ciphertext
column.

```elixir
rename table(:users), :email, to: :legacy_email
alter table(:users), do: add(:encrypted_email, :binary)
```

The previous application expects the original name and must stay stopped. Allow NULL
in `legacy_email` before new inserts resume. For searchable fields, add `email_lookup`
as `:binary` plus an index.

## 2. Deploy the transitional resource

```elixir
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
  attribute :org_id, :string, allow_nil?: false
  attribute :legacy_email, :string, sensitive?: true
  attribute :email, :string, public?: true
end
```

Match `org_id` to the actual tenant column. Verify each tenant can read only its
own rows. `scope :tenant` alone selects a key without filtering the table.

Only the migration tasks should use this resource until verification succeeds.
Reads of `:email` return nil for unfilled rows. Writes can make `legacy_email` stale.

## 3. Backfill

```bash
mix ash_vault.backfill MyApp.Accounts.User email --tenant acme --dry-run
mix ash_vault.backfill MyApp.Accounts.User email --tenant acme
mix ash_vault.backfill MyApp.Accounts.User email --all-tenants MyApp.Accounts.list_tenant_ids/0 --batch-size 1000 --yes
```

Options: `--from ATTR`, `--batch-size N` (positive integer, default 500), `--tenant`, `--all-tenants MFA`,
`--domain`, `--action NAME` (update action; must be `require_atomic? false`), `--dry-run`,
`--verify`, `--resume-from ID` (one tenant only), `--sample N`, `--yes`, `--lookup`.

- Each write requires an unchanged source and a NULL target. A conflict stops the run.
  Stop competing writers, investigate the change and rerun from the last completed batch.
- With `encrypt_nil?: false`, explicitly clearing a field also clears its declared
  `backfill_from` source. Make that source nullable. A `--from` override alone cannot
  synchronize clears. Reconcile earlier clears before rerunning any migration.
- Each batch is its own transaction. The table is never locked in one.
- Do not combine `--all-tenants` with `--resume-from` (refused).
- Do not pass the `encrypted_<field>` column as `--from`/`backfill_from` (refused).
- `--lookup` fills NULL tokens on rows with ciphertext. Changing the lookup key requires
  a separate coordinated rebuild of populated tokens. Keep `normalize:` unchanged.
- From code: `AshVault.Backfill.run(MyApp.Accounts.User, :email, tenant: "acme", from: :legacy_email)`
  returns `{:ok, stats}`, `{:error, exception}` (bad plan or provider preflight) or
  `{:error, exception, stats}` (a batch failed) (usable in a release without Mix).
- Pass `--tenant` or `--all-tenants` (not both) for a `scope :tenant` resource; omit both
  only for `scope :global`.

## 4. Verify every row

```bash
mix ash_vault.verify MyApp.Accounts.User email --tenant acme --sample 0
```

Decrypts rows and compares with the plaintext column (and recomputes lookup tokens for
searchable fields). Non-zero exit on any mismatch. Run `--sample 0` (every row) once per
tenant before cut-over. A positive sample includes both endpoints even for
`--sample 1`. Negative sizes are invalid. Verification needs no update action
or current data key. Checking a searchable token can create a missing lookup key.
On a mismatch, keep both copies and investigate the write history. Never reset
ciphertext from a potentially stale source. Reconcile and repeat full verification.

## 5. Switch readers and writers to the encrypted field

Move every reader/writer, job, export and admin tool onto `:email` with a tenant. Load
the calculation or use `decrypt_by_default`. Resume traffic after a clean verification.
Once writes resume, the plaintext column may be obsolete. A rollback must reconcile
subsequent writes first.
Watch for `AshVault.Errors.MissingScope` (or Ash's tenant-required error on a multitenant
resource) from jobs/scripts that read without a tenant.

## 6. Contract

Drop `legacy_email` in a later migration. Remove `backfill_from` and the
`legacy_email` attribute in the same deploy.

Backups taken before this migration still hold plaintext, and crypto-erasure cannot reach
them. Age them out if historical plaintext matters.

## Don't

- Don't run the backfill without a reachable provider or without verifying key setup first
  (`mix ash_vault.key_info`).
- Don't pick the scope or `normalize:` casually: changing the scope re-keys everything and
  changing `normalize:` orphans tokens.
- Don't make a field `unique?: true` until the backfill is done, and check duplicates first:
  `GROUP BY email_lookup HAVING count(*) > 1`.
