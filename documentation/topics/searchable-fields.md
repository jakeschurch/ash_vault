# Searchable fields

Set `searchable?: true` to query an encrypted field by **equality**. AshVault
stores a deterministic lookup token beside the ciphertext. Sorting and prefix
matches are still unavailable.

```elixir
ash_vault do
  vault MyApp.Vault

  encrypt :email, searchable?: true, unique?: true, normalize: :downcase_trim
end
```

Anyone who can read the tokens can see which rows share the same normalized
value within a scope. Decide whether that's acceptable for each field. See
[The equality-leakage tradeoff](#the-equality-leakage-tradeoff-stated-plainly).

## Why the ciphertext itself is not searchable

AES-GCM uses a fresh nonce on every write. Two rows with the same email address
have different ciphertexts. A unique index on `encrypted_email` can't enforce
unique email addresses, and encrypting a search term again won't find either row.
The decrypt calculation is `filterable?: false, sortable?: false`.

A searchable field uses two columns.

```
plaintext
  ├── AES-GCM → encrypted_email   (randomized, authenticated, unsearchable)
  └── HMAC    → email_lookup      (deterministic, indexable, one-way)
```

You query and constrain on `email_lookup`, and decrypt `encrypted_email` only after
finding the row.

## The key that makes the token is not the key that decrypts

The provider returns a separate, non-rotating secret for each scope through
`c:AshVault.KeyProvider.lookup_key/1`. It's independent of the data encryption
key. HKDF (RFC 5869) derives a key for each resource and field from that secret.

```
lookup_key_for_field =
  HKDF-SHA256(ikm:  provider_lookup_key(scope),
              info: "ash_vault:lookup:v1|" <> inspect(resource) <> "|" <> field)

email_lookup = HMAC-SHA256(lookup_key_for_field, normalize(plaintext))
```

The same address in two fields, two resources or two scopes produces unrelated
tokens. A match tells you about values in one field of one resource in one scope.

* **Rotation preserves lookups.** `AshVault.rotate_key!/2` leaves the lookup
  key alone. If it changed, logins would miss existing users and unique indexes
  could admit duplicates. `test/ash_vault/lookup_rotation_test.exs` compares
  the lookup key bytes before and after rotation.
* **Erasure destroys the lookup key.** `AshVault.destroy_keys!/2` covers the
  lookup key under the same tombstone. Later lookups raise
  `AshVault.Errors.KeyDestroyed`. The provider won't mint a replacement.
* **The provider must implement `lookup_key/1`.** The DSL checks this at
  compile time. `AshVault.KeyProviders.Memory`, `AshVault.KeyProviders.Local`
  and `AshVault.KeyProviders.OpenBao` all support searchable fields.

### Changing a lookup key

Changing a lookup key invalidates all existing tokens under that key.
`mix ash_vault.backfill --lookup` skips populated tokens. AshVault provides no
automatic lookup-key migration.

Plan a coordinated rebuild for every affected resource and field. Pause writes and
equality lookups, retain the old key and tokens for rollback, and compute replacement
tokens from the authoritative values in a separate column. Validate completeness,
lookup results and uniqueness under the replacement key before switching all clients
and indexes together. Resume traffic only after the switch is verified.

## Querying

Use `filter_by/4` or the generated read action. Both apply the same
normalization as a write. Building a token by hand risks a mismatch that
looks like a missing row.

### `AshVault.Query.filter_by/4`

```elixir
MyApp.Accounts.User
|> AshVault.Query.filter_by(:email, "Jake@Example.com", tenant: "acme")
|> Ash.read!(tenant: "acme")
```

It returns an ordinary `Ash.Query`, so it composes:

```elixir
MyApp.Accounts.User
|> Ash.Query.filter(active == true)
|> AshVault.Query.filter_by(:email, "jake@example.com", tenant: "acme")
```

### The generated `:by_<field>` read action

`searchable?: true` also generates a read action taking the plaintext as a
`sensitive?: true` argument. That is the one to expose through a code interface — which
AshVault does **not** write for you, because the interface belongs to your domain:

```elixir
# in your domain
resource MyApp.Accounts.User do
  define :get_user_by_email, action: :by_email, args: [:email], get?: true
end

MyApp.Accounts.get_user_by_email!("jake@example.com", tenant: "acme")
```

### A missing tenant is an error, never an empty result

Both paths resolve the scope from the query tenant using the same
`AshVault.Scope` as a write. A tenant-scoped query without a tenant fails
with `AshVault.Errors.MissingScope`. An empty result here could make a login
form report an unknown user or a registration form offer an address that's
already taken.

* `filter_by/4` raises.
* The generated action adds an error to the query. `Ash.read/2` returns
  `{:error, _}` and `Ash.read!/2` raises.

## Normalization

`normalize:` decides what "equal" means: `:none` (the default), `:downcase`,
`:downcase_trim`, or an MFA / 1-arity function returning a binary.

The default is `:none` deliberately. Silent normalization changes equality semantics, and
for an email field you should opt in knowingly.

> #### Normalization is applied to the stored value too {: .warning}
>
> The token must be the hash of exactly the bytes that were encrypted, so the *normalized*
> value is what gets encrypted. With `normalize: :downcase_trim`, writing
> `" Jake@Example.COM "` stores — and later decrypts to — `"jake@example.com"`.
>
> This is deliberate. A token that did not match the value sitting beside it would be
> worse: the row would be findable under one spelling and readable as another.

> #### Changing `normalize:` after rows exist is a one-way door {: .error}
>
> Exactly like changing a password hash function — except worse, because AshVault
> encrypts the normalized value. Existing rows keep both their old tokens *and* their old
> spelling in the ciphertext, so they stop matching, and there is no way to bring them
> back into agreement without re-encrypting them.
>
> `mix ash_vault.backfill --lookup` deliberately **refuses** to paper over this: on
> finding a row whose ciphertext does not match the current normalization it aborts,
> naming the row, rather than writing a token that would make the row findable under one
> spelling and readable as another. Decide `normalize:` before the column has rows in it.

Normalization operates on a binary. `searchable?: true` on a field whose type is not one
of `:string`, `:ci_string`, `:binary` or `:uuid` is a compile-time DSL error unless you
supply a custom `normalize:` MFA — AshVault will not `to_string/1` a struct for you.
`inspect/1` output is a stable-looking string that would quietly become the searchable
identity of the row, and two values differing only where `inspect/1` truncates would
collide.

## `unique?`

Set `searchable?: true` and `unique?: true` together. AshVault adds an
`Ash.Resource.Identity` named `<field>_lookup_unique` on `[<field>_lookup]`.
The DSL rejects `unique?: true` without a lookup token.

* **Uniqueness is per tenant.** Ash adds the multitenancy attribute to the
  index and any pre-check query unless the identity sets `all_tenants?`.
  Leave it out of the identity's `keys`. That list determines what callers
  must pass to `Ash.get/3` and upserts.
* **Multiple rows can have a nil value.** The default `nils_distinct?: true`
  matches a standard PostgreSQL unique index.
* **ETS transaction groups enforce identities on write.** If your Ash version
  supports `transaction_group`, resources in a group need no pre-check.
* **Mnesia and ETS outside a transaction group need a pre-check.** Supply
  the domain explicitly.

  ```elixir
  encrypt :email, searchable?: true, unique?: true, pre_check_with: MyApp.Domain
  ```

  The check runs after encryption, when the normalized token is available.
  It costs a read on every write. Two concurrent creates can both pass
  before either commits. On PostgreSQL, rely on the generated unique index.

## What `unique?` unlocks

### Upsert by an encrypted field

Use the generated identity as the conflict target. For example, to create
or update a user by email, set `upsert_identity :email_lookup_unique`.

```elixir
create :register_or_update do
  accept [:org_id, :email]

  upsert? true
  upsert_identity :email_lookup_unique
end
```

```elixir
MyApp.User
|> Ash.Changeset.for_create(:register_or_update, %{org_id: org, email: "Jake@Example.com"})
|> Ash.create!(tenant: org)
```

Ash uses the identity's column names for the conflict target. With attribute
multitenancy, Ash adds the tenant column. Here's the resulting SQL.

  ```sql
  INSERT INTO "users" (..., "email_lookup", "encrypted_email") VALUES (...)
  ON CONFLICT ("org_id", "email_lookup")
  DO UPDATE SET "encrypted_email" = EXCLUDED."encrypted_email"
  ```

Ash skips identity validation for the upsert target. By the time the data
layer reads the values inside `Ash.Changeset.with_hooks/3`, the
`before_action` hook has set both ciphertext and lookup token.

* **An update re-encrypts the value.** The new nonce changes the ciphertext.
  The token stays the same for the same normalized value.
* **Uniqueness is per tenant.** Each tenant has its own lookup key, and
  `org_id` also appears in the conflict target.
* **A missing email never matches.** If the field allows `nil`, its token
  is NULL. Each such upsert inserts a new row.
* **Keep the columns together.** Omit `upsert_fields` or pass
  `[:encrypted_email, :email_lookup]`. The public `:email` is a calculation,
  so listing it can leave the old ciphertext untouched. When you list the
  ciphertext on an action, AshVault adds the lookup column. Call-site overrides
  must include both columns or neither. Otherwise a primary-key conflict could
  update the email while leaving the old address searchable.

Changing `normalize:` changes the conflict key. An upsert can then insert a
duplicate because the stored token no longer matches. Plan a coordinated
rebuild. The [migration task](#migration) only fills missing tokens.

### `Ash.get/3` by the generated identity

The identity is an ordinary one, so it works as an `Ash.get/3` key — with the token, not
the plaintext, because `keys` is `[:email_lookup]`:

```elixir
token = AshVault.Lookup.token_for!(MyApp.User, :email, "jake@example.com", context)

{:ok, user} = Ash.get(MyApp.User, [email_lookup: token], tenant: "acme")
```

Prefer `AshVault.Query.filter_by/4` or the generated `:by_<field>` action for ordinary
lookups: they take the plaintext and build the token for you, with the scope resolved the
same way a write resolves it. Reach for `Ash.get/3` when you already hold a token — the
one case being code that read the column and now wants the row back.

### Finding duplicates: `GROUP BY <field>_lookup`

Before you can add `unique?: true` to an existing column you have to know whether it is
already unique. The token column answers that with no key and no decryption at all:

```sql
SELECT email_lookup, count(*), array_agg(id)
FROM users
WHERE org_id = $1 AND email_lookup IS NOT NULL
GROUP BY email_lookup
HAVING count(*) > 1;
```

Then resolve a group back to rows through an ordinary filter — still without decrypting
anything:

```elixir
MyApp.User
|> Ash.Query.filter(email_lookup == ^token)
|> Ash.read!(tenant: org)
```

Two caveats:

* **The group means "same normalized value", not "same email".** `:downcase_trim` puts
  `" Jake@Example.COM "` and `"jake@example.com"` in one group; `:none` does not. The
  column implements exactly one equality relation, and it is the one `normalize:` chose.
* **Duplicates never span tenants.** Each scope has its own token key, so a `GROUP BY`
  across the whole table can only ever group rows within one tenant. That is the leakage
  boundary working as intended — and it means dedupe is a per-tenant job.

This query is also, uncomfortably, exactly what an attacker with a database dump runs. See
[the equality-leakage tradeoff](#the-equality-leakage-tradeoff-stated-plainly).

## AshAuthentication

A password login has to find a user by email before it can check a password, so a
searchable field is the only thing that makes an encrypted email column compatible with
authentication at all. The lookup side works, and works well. The
`AshAuthentication.Strategy.Password` **DSL** does not — it cannot be pointed at an
AshVault-encrypted `identity_field`, for three independent reasons, all of them downstream
of the same fact: `encrypt` removes the plaintext attribute.

1. `identity_field` must name an attribute that is uniquely constrained, i.e.
   `identity :unique_email, [:email]`. That identity enforces nothing once the attribute is
   a calculation — there is no column for the index to cover — and
   `AshVault.Verifiers.VerifyVault` rejects it as a DSL error for exactly that reason.
2. The register action AshAuthentication generates carries
   `require_attributes: [identity_field]`, and Ash dereferences that name as an attribute
   while building the changeset. The attribute is gone, so the first registration raises
   `BadMapError`.
3. `SignInPreparation` filters `ref(identity_field) == ^identity`. The decrypt calculation
   is `filterable?: false`, so that is an `Ash.Error.Query.InvalidFilterReference`. A
   hand-written sign-in action cannot route around it, because AshAuthentication *requires*
   that preparation to be present on whatever action `sign_in_action_name` names.

Tenant threading — the thing that looks most likely to break — is fine:
`AshAuthentication.Strategy.Password.Actions.sign_in/3` passes its options straight into
`Ash.Query.for_read/4`, so `tenant:` reaches the query.

What does work, and is what the example application demonstrates end to end, is using
AshAuthentication's password *machinery* with AshVault's lookup:

```elixir
create :register do
  accept [:org_id, :email]

  argument :password, :string, allow_nil?: false, sensitive?: true
  argument :password_confirmation, :string, allow_nil?: false, sensitive?: true

  validate confirm(:password, :password_confirmation)
  change MyApp.HashPassword          # AshAuthentication.BcryptProvider.hash/1
end

read :sign_in do
  argument :email, :string, allow_nil?: false, sensitive?: true
  argument :password, :string, allow_nil?: false, sensitive?: true

  prepare {AshVault.Preparations.FilterByLookup, field: :email}
  prepare MyApp.VerifyPassword       # AshAuthentication.BcryptProvider.valid?/2
  get? true
end
```

The hash is byte-for-byte what a stock AshAuthentication application stores, the miss path
still calls `simulate/0`, and a sign-in with no tenant raises
`AshVault.Errors.MissingScope` rather than reading as "no such user". `example/` has the
whole thing, and `mix example.demo` narrates it.

AshVault does **not** depend on ash_authentication. It is a dev/test dependency of the
library and an ordinary dependency of the example application.

## Migration

`--lookup` fills **missing** tokens on a field that already holds ciphertext.
It cannot replace stale tokens or repair a changed `normalize:`.

To make an existing encrypted field searchable:

1. **Expand** — an ordinary migration adds the `<field>_lookup` column and its index.
2. **Deploy** the resource with `searchable?: true` (and `unique?: true` only *after* step
   3, so the backfill is not fighting a constraint on half-populated data).
3. **Backfill** — `mix ash_vault.backfill MyApp.User email --tenant acme --lookup`. It
   reads, decrypts, normalizes, hashes, and writes **only** the token column; the
   ciphertext is never rewritten.

Like the ciphertext backfill it is resumable and idempotent with no state file: it selects
only rows whose token `IS NULL` and whose ciphertext `IS NOT NULL`, so a second run is a
no-op. Run `--verify` separately if you still have the plaintext source. It checks
both the decrypted value and the recomputed token.

## The equality-leakage tradeoff, stated plainly

A lookup token column is a deliberate disclosure. Anyone with the database — including
every historical backup — learns:

* **which rows share a value, with no key at all.** Two rows with the same token hold the
  same address. That is a deduplication oracle, a social graph and a re-identification
  vector. It is also exactly what makes the index work; you cannot have one without the
  other.
* **the frequency distribution.** The most common token in a `country` column is the most
  common country.
* **confirmation of a guess, if they also hold the lookup key.** With the key an attacker
  computes `HMAC(key, "alice@example.com")` and checks for its presence. They still cannot
  *decrypt* anything — the lookup key is HKDF-separated from the data key, so holding the
  ability to search is strictly weaker than holding the ability to read. But for a field
  with a small or enumerable domain, "confirm a guess" is equivalent to "recover the
  value" by brute force. HMAC is fast on purpose; it is not a password hash and does not
  pretend to be.

**Low-cardinality fields are a bad fit.** A `searchable?: true` boolean, a country code, a
blood type, a gender — these publish an equality map of your whole table and are close to
not encrypting the column at all. Say no to those.

Per-scope keys keep the leakage inside one tenant: a token in tenant A and a token in
tenant B are unrelated even for the same address, so a shared email never discloses a
cross-customer relationship your customers did not agree to.

### Why not deterministic encryption

Encrypting with a fixed nonce so that equal plaintexts produce equal ciphertexts is the
obvious shortcut, and it is explicitly not the mechanism.

* It destroys the AEAD guarantee. A fixed nonce under GCM is catastrophic: two messages
  under the same key and nonce leak their XOR and the authentication subkey, allowing
  forgery.
* It leaks the same equality relation anyway — so it buys nothing on that axis.
* It is **reversible with the key**, where an HMAC is one-way. The value that can be
  searched would also be the value that can be decrypted, so anything able to search could
  read.

## Related

* `AshVault.Lookup` — the derivation, and the HKDF implementation
* `AshVault.Query` — `filter_by/4` and the generated read action
* `c:AshVault.KeyProvider.lookup_key/1` — the provider contract
* [Threat model](threat-model.md) — the residual-risk entry for lookup tokens
* [Crypto-erasure](crypto-erasure.md) — why destroying the lookup key is part of erasure
* `example/lib/example/accounts/auth_user.ex` — a runnable password login over an
  encrypted, searchable email address
