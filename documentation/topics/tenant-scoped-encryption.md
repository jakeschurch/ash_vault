# Tenant-scoped encryption

By default, the Ash tenant determines which keys encrypt each value. A tenant's
resources share those keys, so destroying them erases that tenant's encrypted
fields across resources.

## How scope resolution works

`AshVault.Vault.Runtime` resolves the scope on each encrypt and decrypt. On a write
it calls the scope module configured on your vault.

```elixir
scope = resolve_scope!(ctx, opts.scope, :encrypt)
```

The default module, `AshVault.Scopes.AshTenant`, reads the tenant from the
`%AshVault.Context{}` built at the Ash boundary. The resulting binary serves
two purposes.

1. It names the key material and tombstone in the provider.
2. It forms part of the authenticated data bound to each value,
   `"ashvault:v1|" <> scope <> "|" <> inspect(resource) <> "|" <> field`.

Use the same scope key for the same tenant on every read and write.

### Finding the tenant

`AshVault.Scopes.AshTenant` looks in two places, first non-nil wins:

1. the top-level `:tenant` field — where both Ash callback context structs carry it,
2. `source_context[:tenant]`, for contexts whose tenant only reached the source context.

`AshVault.Context.Builder` converts both Ash callback structs into a plain map.

* **Writes.** `from_changeset/3` uses `changeset.tenant`. Ash takes a snapshot
  of `source_context` during `for_create` or `for_update`. To include later
  calls to `Ash.Changeset.set_context/2`, the encrypt hook rebuilds the
  context from `changeset.context`.
* **Reads.** `from_calculation/3` uses the calculation context's `:tenant`,
  falling back to `source_context[:private][:tenant]`, just as Ash does.

If neither source supplies a tenant, AshVault returns `AshVault.Errors.MissingScope`.

```
Cannot encrypt MyApp.Accounts.User.email because no Ash tenant was present.

This resource uses tenant-scoped encryption.
Pass a tenant when executing the Ash action or configure another AshVault scope.
```

On a read the message says "Cannot decrypt". Falling back to a shared key
would let the data survive the tenant's erasure.

### `Ash.ToTenant` normalization

Ash hands AshVault the **raw** tenant. `Ash.Changeset`'s `:tenant` field is deliberately
*not* normalized — it may be a binary, an integer, an atom, or a whole `%Organization{}`
struct, depending on what the caller passed:

```elixir
Ash.create!(changeset, tenant: org)        # a struct
Ash.create!(changeset, tenant: org.id)     # a binary
```

Both of those must land on the same key, or one caller cannot read the other's rows.
`AshVault.Scopes.AshTenant.to_scope_key/2` does that normalization:

| Tenant | Scope key |
|---|---|
| a binary | itself |
| an atom | `Atom.to_string/1` |
| an integer | `Integer.to_string/1` |
| a struct with a non-nil `:id` | the stringified id |
| anything else | `MissingScope`, `reason: :unsupported_tenant_shape` |

Ash's own `Ash.ToTenant` protocol reduces a resource struct to its primary key for the
same reason; AshVault's struct clause agrees with it for the ordinary case of a
single-attribute primary key.

An unsupported tenant shape gets a different message. Check the type of the
tenant you passed. The error describes its shape without printing the values.

```
Cannot encrypt MyApp.Accounts.User.email because the tenant is of a shape
AshVault.Scopes.AshTenant cannot turn into a stable scope key.

Received: a map with keys [:org]

A tenant was present — this is not a missing-tenant error. Accepted shapes are:

  * a binary, used as-is
  * an atom or an integer, stringified
  * a struct with a non-nil `:id`, reduced to the stringified id

To support another shape, implement `to_scope_key/2` in your own
`AshVault.Scope` module (see `AshVault.Scopes.AshTenant.to_scope_key/2`) and
configure it as the vault's `:scope`.
```

## Why the scope key must be a stable binary

Changing the binary for a tenant affects two things at once.

* **Provider lookups.** The old tombstone and keys stay under the old scope.
  The provider may treat the new name as a fresh scope, mint version 1 and
  accept writes for a tenant you already erased.
* **Authenticated data.** Even with the same key material, a different scope in
  the associated data causes `AshVault.Errors.CiphertextIntegrityFailed`.

Use a stable string representation. The output of `:erlang.term_to_binary/1`
can change across OTP releases. `AshVault.Vault.Runtime` checks that
`resolve!/1` returns a binary. A tuple, for example, produces this error.

```
MyApp.Scopes.Custom.resolve!/1 returned a 2-tuple, which is not a binary.

AshVault scope keys must be binaries: they name key material in the provider and are
bound into every ciphertext's associated data, so they have to be stable across
processes, releases and OTP upgrades.
```

The vault reports `AshVault.Errors.InvalidScope`. The built-in providers also
reject non-binary scopes directly with `ArgumentError`. The shared provider
tests check both the provider contract and consistent rejection.

For a given scope key, you can find the local directory with
`AshVault.KeyProviders.Local.scope_dir/1` or the Transit key name with
`AshVault.KeyProviders.OpenBao.key_name/1`.

## The scope-agreement rule the verifier enforces

A resource declares a scope, and so does its vault:

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: MyApp.KeyProvider   # scope defaults to AshTenant
end

ash_vault do
  vault MyApp.Vault
  scope :tenant
  encrypt :email
end
```

These are **not** the same setting, and they do different things:

* The **vault's** scope is what data is actually encrypted under.
  `AshVault.Vault.Runtime` resolves it, per operation.
* The **resource's** scope is what the `key_lifecycle` generic actions rotate and destroy,
  and what the mix tasks resolve a `--tenant` against.

If they disagree, rotation and cryptographic erasure act on different keys than the data
was written with — you would destroy a scope, get a success message, and the data would
still be readable. `AshVault.Verifiers.VerifyVault` refuses to compile that:

```
This resource's key scope is AshVault.Scopes.AshTenant but MyApp.Vault encrypts with
MyApp.Scopes.PerUser.

The vault resolves the scope every value is actually encrypted under, while the
resource's `scope` is what the `key_lifecycle` actions rotate and destroy. If the
two disagree, rotation and cryptographic erasure act on the wrong keys.

Either set `scope` to match the vault, or point at a vault built with
`use AshVault.Vault, scope: AshVault.Scopes.AshTenant`.
```

> #### You must restate a non-default scope on the resource {: .warning}
>
> Spark materializes schema defaults into the DSL state, so
> `Spark.Dsl.Extension.fetch_opt/3` cannot tell a *written* `scope :tenant` from the
> default one. Rather than let a silent mismatch through, AshVault requires the resource
> to restate anything that is not the default.
>
> Both defaults are `AshVault.Scopes.AshTenant`, so the common case never trips. But a
> vault built with `scope: AshVault.Scopes.Global` needs `scope :global` on every resource
> using it, and a vault built with `scope: MyApp.Scopes.PerUser` needs
> `scope MyApp.Scopes.PerUser`.
>
> This is stricter than `docs/EXTENSION_SPEC.md` §1 describes, deliberately.

Two matching pairs, for reference:

```elixir
defmodule MyApp.GlobalVault do
  use AshVault.Vault,
    key_provider: MyApp.KeyProvider,
    scope: AshVault.Scopes.Global
end

defmodule MyApp.Notes do
  use Ash.Resource, extensions: [AshVault]

  ash_vault do
    vault MyApp.GlobalVault
    scope :global          # required: the vault's scope is not the default
    encrypt :body
  end
end
```

```elixir
defmodule MyApp.Accounts.User do
  use Ash.Resource, extensions: [AshVault]

  ash_vault do
    vault MyApp.Vault      # AshTenant on both sides — nothing to restate
    encrypt :email
  end
end
```

## One tenant key spans every resource

All encrypted fields sharing the same provider keyring and tenant scope use
the same data key versions. Destroying the scope affects all of them at once.

Each resource and field has its own associated data. Moving the bytes from
`users.encrypted_email` to `contacts.encrypted_phone` fails authentication
even when both values use the same key.

If you need per-record erasure, plan for a scope and provider key per record.
See [Writing a scope](../how-to/writing-a-scope.md).

## Working with tenants in practice

Pass the tenant exactly as you would for any Ash multitenant operation. AshVault adds no
call-site ceremony:

```elixir
MyApp.Accounts.User
|> Ash.Changeset.for_create(:create, %{org_id: org.id, email: "a@b.c"}, tenant: org.id)
|> Ash.create!()

MyApp.Accounts.User
|> Ash.Query.load([:email])
|> Ash.read!(tenant: org.id)
```

Either attribute or schema multitenancy works. AshVault's own test suite uses **attribute**
multitenancy (`org_id`), which keeps a `pg_dump`/restore acceptance test to a single schema
and makes cross-tenant ciphertext substitution expressible as a plain `UPDATE`.

Three things that will bite you:

* **Background jobs, migrations and mix tasks need the tenant too.** Anything that reads or
  writes an encrypted field without one gets `MissingScope`. This is why every `ash_vault.*`
  task takes `--tenant`, or `--all-tenants` naming a zero-arity function.
* **`decrypt_by_default` does not exempt you.** Loading a field automatically still resolves
  a scope; automatic is not tenant-free.
* **Cross-tenant reads.** The decrypt calculation is left at Ash's default
  `multitenancy: :enforce`. A resource that genuinely needs to decrypt across tenants —
  an internal admin view, say — needs Ash's calculation multitenancy escape hatch, and even
  then each row still resolves its own scope from the context it is read in, so a
  cross-tenant read of another tenant's row will fail on the AAD. The honest answer for
  that use case is to read per tenant.

## Related

* [Architecture](architecture.md) — `AshVault.Context` and where it comes from
* [Writing a scope](../how-to/writing-a-scope.md) — per-user, per-row, per-region
* [Crypto-erasure](crypto-erasure.md) — what destroying a tenant's key does
* `AshVault.Scopes.AshTenant`, `AshVault.Scopes.Global`, `AshVault.Verifiers.VerifyVault`
