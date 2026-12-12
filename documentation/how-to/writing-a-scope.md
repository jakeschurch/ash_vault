# Writing a scope

What data should disappear together when a customer asks you to delete it?
Give that data one scope. Destroying a scope's keys erases every encrypted
value that depends on them.

* `AshVault.Scopes.AshTenant` is the default. Each Ash tenant gets its own
  keyring.
* `AshVault.Scopes.Global` always returns `"global"`. Rotation and erasure
  apply to the whole application.

Write a scope if you need a different unit of erasure, such as one user
in a single-tenant app, a row or a region.

## The contract

```elixir
@callback resolve!(AshVault.Context.t()) :: term()
```

Return a binary scope key from the operation's context. Raise
`AshVault.Errors.MissingScope` if you can't resolve one.

### The scope key must be a stable binary

`AshVault.Vault.Runtime` raises `AshVault.Errors.InvalidScope` if
`resolve!/1` returns anything other than a binary.

```
MyApp.Scopes.PerUser.resolve!/1 returned a 2-tuple, which is not a binary.

AshVault scope keys must be binaries: they name key material in the provider and are
bound into every ciphertext's associated data, so they have to be stable across
processes, releases and OTP upgrades.
```

Your code has to keep the value stable. The scope names the provider's
keyring and tombstone. It's also part of the associated data (AAD)
authenticated with each value, along with the resource and field.

If the scope changes for the same subject, the provider looks in the wrong
place for the tombstone and can create a new keyring. Even with the original
key, the new AAD won't authenticate the old ciphertext.

Avoid these two ways of deriving a scope.

```elixir
# WRONG — :erlang.term_to_binary/1 output is not guaranteed stable across OTP releases
def resolve!(ctx), do: :erlang.term_to_binary(ctx.ash_context.tenant)

# WRONG — a hash of a mutable field. Rename the org, lose the data.
def resolve!(ctx), do: Base.encode16(:crypto.hash(:sha256, ctx.ash_context.tenant.name))
```

Start with an immutable ID. Here's the successful case for an ID passed
in the source context. The complete example below handles missing IDs.

```elixir
def resolve!(%AshVault.Context{ash_context: %{source_context: %{user_id: id}}})
    when is_binary(id) or is_integer(id) do
  "user:" <> to_string(id)
end
```

A prefix keeps different kinds of scope distinct in a shared provider and
makes the names easier to recognise in a directory or `bao list transit/keys`.

### `Ash.ToTenant` normalization

A caller can pass a tenant id or a whole `%Organization{}` struct. The
`:tenant` field on `Ash.Changeset` keeps the original value. Your resolver
must return the same scope for both forms so callers can read each other's rows.

`AshVault.Scopes.AshTenant.to_scope_key/2` handles the common cases.

* a binary is used as-is,
* an atom or integer is stringified,
* a struct with a non-nil `:id` is reduced to the stringified id,
* anything else raises `MissingScope` with `reason: :unsupported_tenant_shape`.

Distinguish a missing tenant from one you can't interpret. Describe its
shape in the error so the operator can fix the input without logging
customer data.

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

If you accept a struct shape Ash's own `Ash.ToTenant` protocol already understands,
prefer calling `Ash.ToTenant.to_tenant/2` and stringifying the result, so a tenant struct
and its id land on the same key.

## Failure modes that matter

* **Fail if the tenant is missing.** Falling back to `"global"` puts tenant
  data under a shared key. That data would survive the tenant's erasure.
* **Only use the actor when the actor is the scope.** Otherwise a different
  reader gets different AAD and can't decrypt the row.
* **Keep the field and resource out of the scope key.** They're already in
  the AAD. Including them creates a keyring per field and makes it harder to
  erase a subject in one operation.
* **Estimate the cost of per-row erasure.** Each row needs its own keyring.
  Check your provider's limits and pricing first.
* **Check the context you receive.** Ash passes `ash_context` as a map with
  `:tenant`, `:actor`, `:source_context` and `:phase`. Direct vault callers
  and tests can pass a map, a struct or `nil`.

## A worked example

Per-user scoping, for a single-tenant application that must honour individual deletion
requests. The user id travels in the Ash context rather than as a tenant.

```elixir
defmodule MyApp.Scopes.PerUser do
  @moduledoc """
  One key lineage per user, so a single user's data can be crypto-erased without
  touching anyone else's.

  The user id is read from `source_context[:user_id]`, set by the caller:

      MyApp.Note
      |> Ash.Changeset.for_create(:create, %{body: body})
      |> Ash.Changeset.set_context(%{user_id: user.id})
      |> Ash.create!()

  Costs one provider key per user. Erasure is
  `AshVault.destroy_keys!(MyApp.Vault, "user:" <> user.id)`.
  """

  @behaviour AshVault.Scope

  alias AshVault.Context
  alias AshVault.Errors.MissingScope

  @impl AshVault.Scope
  @spec resolve!(Context.t()) :: binary()
  def resolve!(%Context{} = context) do
    case user_id(context) do
      nil ->
        raise MissingScope.exception(
                resource: context.resource,
                field: context.field,
                scope_module: __MODULE__,
                reason: :no_user_id
              )

      id when is_binary(id) ->
        "user:" <> id

      %_struct{id: id} when is_binary(id) ->
        "user:" <> id

      other ->
        raise MissingScope.exception(
                resource: context.resource,
                field: context.field,
                scope_module: __MODULE__,
                reason: :unsupported_tenant_shape,
                tenant: AshVault.Scope.describe(other)
              )
    end
  end

  defp user_id(%Context{ash_context: ash_context}) when is_map(ash_context) do
    case get_in(ash_context, [Access.key(:source_context, %{}), :user_id]) do
      nil -> get_in(ash_context, [Access.key(:source_context, %{}), :private, :user_id])
      id -> id
    end
  end

  defp user_id(%Context{}), do: nil
end
```

`MissingScope.message/1` has a branch for a `:reason` it does not specifically know, so
`:no_user_id` produces:

```
Cannot encrypt MyApp.Note.body: MyApp.Scopes.PerUser could not resolve a scope (:no_user_id).
```

## Wiring it up

The scope lives on the **vault** — that is the one `AshVault.Vault.Runtime` actually
resolves with:

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault,
    key_provider: MyApp.KeyProviders.Sql,
    scope: MyApp.Scopes.PerUser
end
```

And the resource must **restate** it:

```elixir
ash_vault do
  vault MyApp.Vault
  scope MyApp.Scopes.PerUser

  encrypt :body
end
```

`AshVault.Verifiers.VerifyVault` enforces that agreement at compile time, because the
resource's `scope` is what the `key_lifecycle` actions rotate and destroy while the
vault's is what data is encrypted under. If they disagree:

```
This resource's key scope is AshVault.Scopes.AshTenant but MyApp.Vault encrypts with
MyApp.Scopes.PerUser.

The vault resolves the scope every value is actually encrypted under, while the
resource's `scope` is what the `key_lifecycle` actions rotate and destroy. If the
two disagree, rotation and cryptographic erasure act on the wrong keys.

Either set `scope` to match the vault, or point at a vault built with
`use AshVault.Vault, scope: AshVault.Scopes.AshTenant`.
```

See [Tenant-scoped encryption](../topics/tenant-scoped-encryption.md) for why the check is
a *restatement* rather than an inference.

## Testing it

Use `test/ash_vault/scopes/ash_tenant_test.exs` as a starting point.

* Check each input form. A struct and its id should resolve to the same scope.
* Verify that a missing subject raises `MissingScope` and that an unsupported
  tenant shape raises it with `reason: :unsupported_tenant_shape`.
* Encrypt and decrypt through a vault configured with your scope. Then
  change only the scope and check for `AshVault.Errors.CiphertextIntegrityFailed`.
  Use `AshVault.Test.Support.FixedKeyVault` to keep the key constant. That
  isolates the AAD check.

## Related

* `AshVault.Scope`, `AshVault.Scopes.AshTenant`, `AshVault.Scopes.Global`
* [Tenant-scoped encryption](../topics/tenant-scoped-encryption.md)
* [Crypto-erasure](../topics/crypto-erasure.md) — "erasure is per scope, not per row"
