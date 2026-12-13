# Migrating with `legacy:`

Use `legacy:` when an existing Ash type already handles the column and you need
to keep its readers and API working during a migration. For example, you might
be moving from an app-wide encryption key to per-tenant keys. For a plaintext
column, use `backfill_from:`.

```elixir
attributes do
  # Declared with the type of the AshVault copy.
  attribute :api_key, :binary, public?: true, sensitive?: true
end

ash_vault do
  vault MyApp.Vault
  scope :tenant

  encrypt :api_key,
    legacy: MyApp.Encrypted.Binary,
    encrypt_nil?: false,
    decrypt_for: [MyApp.Checks.IsSystemActor, {MyApp.Checks.Gateway, only: [:read]}]
end
```

## What it generates

| Generated field or hook | Role |
|---|---|
| `api_key` | the original attribute and column, retyped to `MyApp.Encrypted.Binary` — every reader, filter and JSON:API schema stays as it was |
| `encrypted_vault_api_key` | the AshVault ciphertext (`stored_as:` overrides `vault_api_key`; the AEAD binding uses the same name) |
| `vault_api_key` | the private decrypt calculation, of the declared type |
| a global change | on **every** create and update: when the action changes `api_key`, the value is also encrypted into the copy |
| a global preparation | for `decrypt_for` actors, `api_key` reads the decrypted copy when a row has one |

All actions get the dual write. It covers accepted input, `set_attribute/2`,
custom changes and values forced by an earlier `before_action` hook. If an
action leaves the attribute alone, it keeps the ciphertext and stays atomic.

An upsert that lists `api_key` in `upsert_fields` also replaces
`encrypted_vault_api_key`. The verifier rejects `atomic_update/2` on the
attribute and upserts that keep the old ciphertext on conflict.

## Values

AshVault dumps and casts the value through the legacy type before encrypting it.
For a JSON-backed map, both copies have string keys, so `mix ash_vault.verify`
can compare them directly.

## Reads

- `decrypt_for` actors read the AshVault copy. A row without one yet reads the legacy
  value. A decrypt error — `KeyDestroyed`, `ProviderUnavailable`, `ProviderForbidden`,
  integrity — fails the read; it is never answered from the legacy column.
- Everyone else reads the legacy value, subject to your field policies.
- An entry `{check, only: [actions]}` matches only on those read actions, so a broadly
  read resource can decrypt for its system actor on one dedicated action only.
- A native sibling read preserves the action, arguments, actor, tenant, public context,
  filter and lock, bounded to the selected rows' primary keys. Preparations and field
  authorization run again; existing hooks and private state are not reused. Missing,
  duplicate or changed rows fail closed. Pagination is not applied a second time.
  Keep preparations safe to repeat: the dual-read preparation suppresses only its own
  nested read, once per selected field and tenant chunk.
- Caller-supplied record loads retain `query_for: :load`. They cannot gain fresh-read
  authority through the internal read or by setting its public recursion marker.
- Skipped: actor-less reads (so verify compares the real legacy column), the row query
  of a bulk update or destroy, and queries that do not select the attribute.

If you omit `decrypt_for`, all readers keep seeing the legacy value while
AshVault writes and backfills the copy.

## Backfill and verify

Stop legacy-only writers and drain their pending writes **before deploying
dual writes**. Check that Ash filters rows by tenant on shared tables.
If old and new writers overlapped, keep `decrypt_for` disabled and reconcile
existing copies first. A legacy-only edit can leave a stale copy that backfill
will skip. Verify every row before switching readers.

The copy is an ordinary encrypted field named `stored_as`, backfilled from the legacy
attribute:

```bash
mix ash_vault.backfill MyApp.Account vault_api_key --tenant acme
mix ash_vault.verify   MyApp.Account vault_api_key --tenant acme --sample 0
```

On PostgreSQL, backfill encrypts the batch before locking its rows. It then
reads the legacy values again under lock and compares them with the original
values. This lets you backfill types such as Cloak that generate different
ciphertext each time. If the locked read detects a changed value or a newly
filled copy, the batch stops. Pause writers and rerun the batch.

## Rollback

The legacy column is kept current by every write, so an older release keeps working.
It does not write the copy, though: before rolling forward again, set the ciphertext
column to `NULL` and backfill, or the copy may be older than the legacy value.

## Contract

Once every row verifies, replace the declaration with ordinary encryption and preserve
its storage/binding name explicitly:

```elixir
encrypt :api_key, stored_as: :vault_api_key
```

The native public calculation and write argument remain `api_key`; ciphertext stays in
`encrypted_vault_api_key` under the same resource/scope/`vault_api_key` AAD. No sibling,
dual-write change or preference preparation is generated. Remove the old encrypted type
and legacy attribute column after verifying the deployed readers and writers use this
single native path. Never change the resource module or stored binding identity without
an explicit ciphertext migration.

The direct calculation has no trusted action name: an action-only `decrypt_for` entry
remains denied. Preserve authorization with native resource/field policies and normalized
actor/scope checks, or address action lifecycle context separately. Caller-supplied
source context is not authority.
