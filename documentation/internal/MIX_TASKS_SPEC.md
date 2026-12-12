# Mix task family — spec

These are the original task designs. Use `mix help ash_vault.<task>` for
current flags and [Operations](../topics/operations.md) for deployment steps.
For a rename-based migration, pause readers and writers through full
verification. See [Migrating from plaintext](../topics/migrating-from-plaintext.md).

| Task | Purpose | Destructive |
|---|---|---|
| `mix ash_vault.backfill` | encrypt values from an existing plaintext column | no (writes data) |
| `mix ash_vault.verify` | decrypt a sample and compare against a plaintext column | no |
| `mix ash_vault.key_info` | show a scope's key name, current version, per-version timestamps, tombstone state | no |
| `mix ash_vault.rotate` | rotate a scope's key | no (old ciphertext still decrypts) |
| `mix ash_vault.destroy_keys` | cryptographic erasure for a scope | **YES — irreversible** |

Shared conventions for all of them:

- `--domain`, `--tenant` / `--all-tenants`, `--yes` behave identically everywhere.
- All require the app runtime (`Mix.Task.run("app.start")`) and a reachable key provider;
  all check provider health before doing anything and fail with `ProviderUnavailable`
  rather than doing half the job.
- Non-zero exit on any failure, so they compose in a deploy script.
- One `key=value` line per unit of progress; a human-readable summary last.

## `mix ash_vault.destroy_keys` — permanent erasure

This is the task that makes customer data permanently unreadable. It must:

- print the scope, the resources and fields that will become undecryptable, and the current
  key version, then require the operator to **type the scope back** to confirm — `--yes`
  alone is not enough, and there is no `--force`;
- refuse to run at all unless `MIX_ENV` is explicitly passed or `--i-know-what-this-does` is
  given in production;
- report exactly what it destroyed and confirm the tombstone was written;
- be idempotent — destroying an already-destroyed scope reports that and exits 0.

## `mix ash_vault.backfill`

Backfill the ciphertext column in batches. Keep readers, writers and background
jobs paused during a rename-based migration. The schema changes don't need keys.
The backfill and verification do.

## The migration shape this supports

1. Rename `users.email` to `legacy_email` and add `encrypted_email`. Allow null
   values in the legacy column before resuming inserts.
2. Deploy a transitional resource with `encrypt :email, backfill_from: :legacy_email`.
   Only migration tasks should use it while rows are missing ciphertext.
3. Run the backfill with the provider online.
4. Verify every row with `--verify --sample 0`. Resolve any mismatch before cutover.
5. Switch readers and writers to the encrypted field and resume traffic.
6. Remove `backfill_from` and the legacy attribute when you drop the plaintext
   column in a later migration.

### CLI

```
mix ash_vault.backfill MyApp.Accounts.User email [options]

  --from ATTR          plaintext source attribute (default: the field's `backfill_from`)
  --batch-size N       default 500
  --tenant TENANT      required when the key scope is :tenant
  --all-tenants MFA    module/function/arity listing tenants, e.g. MyApp.Accounts.list_tenant_ids/0
  --domain MODULE      Ash domain (inferred when unambiguous)
  --verify             decrypt a sample and compare to the plaintext column; write nothing
  --dry-run            report what would be done; write nothing
  --resume-from ID     start after this primary key
  --yes                skip the confirmation prompt
```

### Behaviour

- Order by primary key ascending; page with a keyset (`pk > last_seen`), never `OFFSET`.
- Filter to rows where the encrypted column `is_nil` — this is what makes the task
  **idempotent** and **resumable** with no state file. A re-run after a crash is a no-op for
  rows already done.
- Each batch is its own transaction. **Never wrap the whole table.**
- Encrypt through the resource's configured vault, using an `%AshVault.Context{}` built from
  the resource, the target field, and the tenant — the same AAD as a normal write, or the
  backfilled rows will not decrypt afterwards. There must be a test asserting a backfilled
  row decrypts through the ordinary read path.
- Guard each update against a changed source or populated target. Stop on a
  conflict and report the last completed batch. Earlier writes may have committed.
- Progress to stdout every batch: rows done, rows remaining, rows/sec, ETA, elapsed.
  Final line is a summary. Keep it parseable — one `key=value` line per batch.
- `--verify` compares decrypted values against the source without writing.
  Use `--sample 0` for every row. Fail on mismatches and unreadable rows.
- Fail fast: check the provider is reachable **before** the first batch, and surface
  `ProviderUnavailable` as a clear message rather than writing half a table. If the provider
  goes away mid-run, stop at the batch boundary and print the resume command including
  `--resume-from`.
- `--all-tenants` loops tenants sequentially, printing a per-tenant summary. A failure in one
  tenant stops the run and names the tenant.
- Refuse to run when the target field's encrypted column does not exist, or when the field is
  not configured under `ash_vault` — with a message naming the missing piece.

### Non-goals

- No down-migration / decrypt-back mode in v1. If you need one, the plaintext column is still
  there until step 6; say so in the guide.
- No parallelism across batches in v1. It is I/O bound on the provider, and a single ordered
  stream keeps resumability trivially correct.

## Tests

`test/mix/ash_vault_backfill_test.exs`, `@moduletag :postgres`:

- seeds `LegacyUser` rows with plaintext, runs the task, asserts every row has ciphertext and
  that reading through Ash returns the original plaintext
- second run is a no-op (asserts ciphertext bytes unchanged — not merely "still decrypts",
  since re-encrypting would produce a different nonce)
- `--dry-run` writes nothing
- `--verify` passes after a good backfill, and fails (non-zero) when a row is corrupted
- a batch boundary crash (simulate by making the provider fail on batch 2) leaves batch 1
  committed and the printed resume command works
- multi-tenant: two tenants, each backfilled under its own key; cross-tenant read fails
