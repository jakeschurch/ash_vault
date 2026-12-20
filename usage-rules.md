# Rules for working with AshVault

AshVault encrypts attributes under the tenant's keys by default. Keep those keys
outside database backups so a restore can't undo erasure. Read the rules below
before changing an encrypted resource.

## Setup

Use Ash 3.37.2 or later within 3.x. With AshPostgres, use 2.15.2 or later within 2.x;
earlier releases have tenant-isolation vulnerabilities. Keep the application's
lockfile current and run `mix hex.audit` after dependency updates.

```elixir
# The vault defaults to AES-256-GCM, tenant scope and manual rotation.
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.Local
end

# Run once during deployment, after configuring the key directory.
:ok = MyApp.Vault.setup()

# In application.ex, supervise the provider alongside the repo.
children = [MyApp.Repo] ++ MyApp.Vault.child_specs()

# On the resource, declare which attributes to encrypt.
defmodule MyApp.Accounts.User do
  use Ash.Resource, domain: MyApp.Accounts, data_layer: AshPostgres.DataLayer,
    extensions: [AshVault]

  ash_vault do
    vault MyApp.Vault
    encrypt :email
    encrypt :ssn, encrypt_nil?: false
    decrypt_by_default [:email]
  end

  attributes do
    attribute :email, :string, public?: true   # still declared: gives AshVault the type
    attribute :ssn, :string
  end
end
```

Add `:ash_vault` to `import_deps` in `.formatter.exs`.

## What `encrypt` does to your resource

- `encrypt :email` **removes** the `:email` attribute. It adds a private, sensitive
  `encrypted_email` `:binary` attribute and an `:email` **calculation** that decrypts.
- Migrations/codegen therefore see an `encrypted_email` (`bytea`) column and **no** `email`
  column. Never add a plaintext `email` column by hand.
- Writes still take `email` as an action input; `AshVault.Changes.Encrypt` encrypts it in a
  `before_action` hook (in `atomic/3` for atomic updates) and scrubs the plaintext from the
  changeset. Omit an encrypted argument to preserve its value on update. Passing `nil`
  explicitly fails for a field declared with `allow_nil?: false`.
- Reads: `email` is a calculation. Load it (`Ash.Query.load(query, [:email])`) or list it in
  `decrypt_by_default [:email]`. An unloaded field is `%Ash.NotLoaded{}`, not a value.
- **Do not** filter, sort, aggregate or add identities/custom indexes on an encrypted field.
  The calculation is `filterable?: false, sortable?: false` and ciphertext is randomized.
  Identities or custom indexes naming an encrypted field are a compile-time DSL error.
- Omit `upsert_fields` or list the backing columns. For searchable email, use
  `[:encrypted_email, :email_lookup]`. For ordinary encryption, use `[:encrypted_email]`.
  The plaintext name `:email` is a calculation. If an upsert clears the ciphertext
  during migration, include the declared `backfill_from` column too.

`encrypt :email, stored_as: :vault_email` keeps the public calculation and write input
named `email`, but stores only `encrypted_vault_email` and retains `vault_email` in its
cryptographic binding. Use this to contract a verified legacy migration without
renaming/re-encrypting its ciphertext. There is no sibling calculation, dual-write or
legacy read fallback. Keep `stored_as` immutable once ciphertext exists. Use
`AshVault.encrypted_field_name(Resource, :email)` to resolve the backing attribute;
the one-argument helper only applies the default naming convention. Lookup-token names
and derivation remain logical, so this option does not migrate lookup tokens.

AAD binds tenant scope, resource module and the stable field identity, not record IDs.
Corruption and cross-scope/resource/field substitution fail authentication; replay within
one scope/resource/field is not prevented. Do not claim row identity binding.

## Migrating an already-encrypted attribute: `legacy:`

```elixir
attribute :api_key, :binary, public?: true, sensitive?: true

encrypt :api_key, legacy: MyApp.Encrypted.Binary, decrypt_for: [MyApp.Checks.System]
```

- Declare the attribute with the type of the AshVault copy; `legacy:` names the type its
  existing column is stored with. Do NOT declare the `vault_<field>` sibling yourself.
- Never add per-action dual-write changes: every create/update that changes the field is
  mirrored automatically, atomically where the action is atomic.
- Do not write the field with `atomic_update/2`, and do not exclude
  `encrypted_vault_<field>` from an upsert that rewrites the field; both are compile errors.
- `decrypt_for` decides who reads the AshVault copy; use `{check, only: [action]}` to
  confine a broad actor (a system actor) to one read action.
- Check modules receive normalized `tenant`, `resource`, `field`, `phase`, and
  `source_context` alongside `action`. Use the top-level tenant for scope checks;
  caller-supplied values remain nested in `source_context`. Calculations have no action,
  so an `only:` entry never admits them. Existing `DecryptFor.allowed?/3` callers retain
  action-only context; `allowed?/4` accepts additional context.
- Drain legacy-only writers before deploying dual writes. If they overlapped,
  reconcile existing copies before allowing readers to prefer them.
- Use the stored name as a positional argument. Run
  `mix ash_vault.backfill MyApp.Account vault_api_key --tenant acme` and then
  `mix ash_vault.verify MyApp.Account vault_api_key --tenant acme --sample 0`.
- For randomized legacy types such as Cloak, use a data layer with transactions
  and `FOR UPDATE` row locks. Backfill compares decoded values under lock.
  If a concurrent edit stops the batch, pause writers and retry.
- Legacy siblings use a native read with the original action, arguments, actor, tenant,
  public context, filter and lock, bounded to the selected rows' primary keys. Native
  preparations and field authorization run again; keep preparations safe to repeat.
  Missing, duplicate or changed rows fail closed. Offset and cursor pagination are not
  applied twice. Caller-supplied record loads retain `query_for: :load` and cannot gain
  fresh-read authority through the internal read or its public context marker.

## Looking up by value: searchable fields

Enable equality lookups on each field you need to search.

```elixir
encrypt :email, searchable?: true, unique?: true, normalize: :downcase_trim
```

This adds a deterministic `email_lookup` HMAC column and a generated read action `:by_email`.

```elixir
AshVault.Query.filter_by(MyApp.Accounts.User, :email, "a@b.com", tenant: org_id) |> Ash.read!()
```

- **Never** build or compare tokens by hand, and never filter on `<field>_lookup` directly
  with a hand-made value. Use `AshVault.Query.filter_by/4` or the `:by_<field>` action.
- Searchable fields leak equality (which rows share a value) to anyone with the database.
  Do not make low-cardinality fields (booleans, country, status) searchable.
- Decide `normalize:` before rows exist. Changing it later silently breaks matching.
- `AshVault.KeyProviders.OpenBaoTransit` cannot serve searchable fields.

See `usage-rules/searchable_fields.md`.

## API tokens: macaroons

For API keys or any bearer token naming a record, declare a `macaroon` in `ash_vault`
instead of hand-rolling token hashing or `Vault.mac!/2` schemes. It generates
`:mint_<name>` and `:<name>_by_token` actions. Holders can narrow a token with
`AshVault.Macaroon.attenuate/2`. Revocation works per record (`revoked_when`), per scope
(`:mac` rotation) or by erasure.

- `phase: :authorize` caveats are enforced **only** where policies use
  `AshVault.Checks.MacaroonAllows`. Cover every resource a token actor can reach.
- Bind a caveat to a record with `AshVault.Macaroon.Caveats.RecordAttribute`.
  Add `deadline?: true` for a stored expiry. The read rechecks token expiry
  and record deadlines after the query.
- Caveat checks must only narrow. Never grant more based on a caveat's value.
- With the default `accepted_key_versions 1`, any `:mac` rotation revokes every token in the
  scope.
- `revoked_when` must evaluate to exactly `false` for a live token. `nil` revokes.
- For tokens handed to other services, add a `rotation` (successor minting, delivery,
  quiet-period revocation) instead of rotating by hand.

See `usage-rules/macaroons.md`.

## A scope is required on every operation

Pass the tenant on reads, writes, lookups, rotation and erasure. Include it in
background jobs and scripts too. For example, use `Ash.create!(cs, tenant: org_id)`.

If the tenant is missing, `filter_by/4`, `:by_<field>` and direct vault calls can
raise `AshVault.Errors.MissingScope`. Ash may reject a multitenant request first.
Handle either error explicitly. For one global scope, set `scope: AshVault.Scopes.Global`
on the vault and `scope :global` on every resource.

## Errors: never conflate them

| Error | Meaning | Correct response |
|---|---|---|
| `AshVault.Errors.KeyDestroyed` | A tombstone blocks key access. | Check the destroy result before confirming erasure. |
| `AshVault.Errors.KeyNotFound` | The requested key or version is missing. | Investigate the missing key. |
| `AshVault.Errors.ProviderUnavailable` | The provider couldn't confirm the key's state. | Alert and retry when the provider recovers. |
| `AshVault.Errors.ProviderForbidden` | The provider refused the request (`403`). | Check the policy, token and address before retrying. |
| `AshVault.Errors.CiphertextIntegrityFailed` | Authentication failed. | Investigate tampering or a mismatched tenant, field or key as a security incident. |

- Only a confirmed erasure means the data is gone. Never present an outage as deletion.
- An OpenBao MAC `400` is rechecked against tombstones and key metadata. A confirmed
  tombstone is `KeyDestroyed`; a missing or retired key version is `KeyNotFound`.
  Ambiguous metadata stays unavailable. Pairing the Transit MAC with raw keys raises
  `ArgumentError`; fix the provider configuration instead of retrying.
- **Never** `rescue`/`catch` AshVault errors and continue with a blank or default value.
  A swallowed decrypt error is a silent wrong answer.
- Through Ash actions they arrive wrapped in `Ash.Error.Invalid`; match the inner struct in
  `errors`, not the Ash error class. Direct vault/`AshVault.*!` calls raise the struct.

## Rotation and erasure

- `AshVault.rotate_key!(MyApp.Vault, scope)` mints a new key version. Old rows keep
  decrypting with their original key versions. Lookup tokens stay the same.
- `AshVault.destroy_keys!(MyApp.Vault, scope)` is **irreversible**. Never call it from
  anything a user, test fixture or retry loop can reach without a human decision.
- Keep the key store a different system from the database, excluded from DB backups.

See `usage-rules/rotation_and_erasure.md`.

## Caching and logging

- Leave `cache:` off unless you can tolerate the delay after out-of-band erasure.
  Allow for a pending provider read plus the current or historical TTL after insertion.
- For the native cache fixes, run `mix deps.update ash_vault ash_vault_rustler`.
  Both packages must resolve to the same version, at least 0.3.3.
- Upgrade all cached providers before changing backends. Older peers cannot
  acknowledge the new eviction callback. Retry failed erasures after the rollout.
  Both backends reject refills started before a full flush.
- Keep plaintext and key material out of logs, telemetry, errors, params and metadata.
  Mark any additional plaintext arguments `sensitive?: true`, just like the generated ones.

## Sub-rules

- `usage-rules/dsl.md`: every `ash_vault` DSL option
- `usage-rules/vaults_and_key_providers.md`: vault options, providers, supervision, config
- `usage-rules/searchable_fields.md`: lookups, `unique?`, `normalize:`, `pre_check_with:`
- `usage-rules/rotation_and_erasure.md`: rotate, destroy, tombstones, `key_lifecycle`, mix tasks
- `usage-rules/migrating_from_plaintext.md`: expand / backfill / verify / cut over / contract
- `usage-rules/macaroons.md`: attenuable API tokens, caveats, policies, revocation
- `usage-rules/macs.md`: `mac!/2` and `verify_mac!/4`
- `usage-rules/testing.md`: Memory provider in tests, assertions, pitfalls

## Leases

- Use the `lease` DSL and generated actions for time-limited ownership.
  Declare scope attributes and verified actor fields explicitly. Set the
  tenant and actor on the Ash input. TTL is in seconds.
- Authorize the scope of each action. Restrict revoke to administrators.
  Use `AshVault.Checks.HoldsLease` alongside ordinary permission checks.
- For PostgreSQL write protection require `:transactional` and run both
  the check and write in the same outer transaction and primary repository.
  A Kubernetes coordination lease cannot fence another store's writes.
- Keep credential delivery in a trusted source for OpenBao dynamic secrets.
  Treat uncertain results as unavailable and reconcile before retrying.
