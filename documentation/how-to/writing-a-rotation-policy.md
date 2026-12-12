# Writing a rotation policy

A rotation policy decides when a write should use a new key version.
Reads always use the version recorded in the envelope.

Keep the default `AshVault.RotationPolicies.Manual` if you rotate from a
scheduled job or on demand. Call `mix ash_vault.rotate`, `AshVault.rotate_key!/2`
or a `key_lifecycle` generic action when you're ready.

## The contract

```elixir
@callback policy(scope :: term(), AshVault.Context.t()) :: AshVault.RotationPolicy.t()
```

Return an `AshVault.RotationPolicy` struct.

```elixir
%AshVault.RotationPolicy{
  strategy: :manual | :age | :provider,
  max_age: Duration.t() | nil,
  rotate_on_write?: boolean()
}
```

`AshVault.RotationPolicy.due?/3` checks the strategy.

* `:manual` and `:provider` are never due. You or your key store handle rotation.
* `:age` is due when `key_info.created_at` is strictly earlier than
  `now - max_age`. A key exactly at the cutoff isn't due yet.

`AshVault.Vault.Runtime` checks both conditions before rotating.

```elixir
if policy.rotate_on_write? and RotationPolicy.due?(policy, key_info) do
  rotate_best_effort(key_info, scope, ctx, opts)
else
  key_info
end
```

Set `rotate_on_write?: true` to act on the schedule during writes. Leave it
`false` if a job checks `due?/3` and calls `AshVault.rotate_key!/2` itself.

With `:provider`, your key store runs its own schedule. AshVault uses
whatever key `current_key/1` returns.

## Failure modes that matter

### Rotation must never fail a write

If `rotate/1` times out, `AshVault.Vault.Runtime` logs a warning and
continues with the key it already fetched.

```
AshVault: key rotation for scope sha256:822b33ad87c1 failed (:timeout);
continuing with the existing key for MyApp.Accounts.User.email
```

The warning identifies the scope by its fingerprint. If a rotation request
times out, check the current version before retrying. The provider may have
committed the rotation.

### …except when the scope is destroyed

If `rotate/1` or the subsequent `current_key/1` returns `{:error, :destroyed}`,
the runtime raises `AshVault.Errors.KeyDestroyed`. A write using the previous key
would leave you with unreadable ciphertext. Let the runtime handle rotation
so your policy keeps this protection.

### `policy/2` runs on every single write

Return a module attribute when you can. Avoid network calls, database queries
and blocking `GenServer` calls. If the policy needs external state, refresh
an ETS table periodically and read it here.

### `:age` needs a truthful `created_at`

If your provider substitutes `DateTime.utc_now()` for a missing timestamp,
the key looks new on every write and rotation never fires. The contract
suite checks that `created_at` stays stable across calls. See
[Writing a key provider](writing-a-key-provider.md).

### Rotation is not re-encryption

Rotation limits how much new data you encrypt with the same key.
Yesterday's rows still need yesterday's key until you re-encrypt them.
See [Rotation](../topics/rotation.md).

### Rotating per write is not a security upgrade

`AshVault.Test.Support.RotateOnWritePolicy` sets `max_age: Duration.new!(second: 0)`
and `rotate_on_write?: true` to exercise rotation on every write. Keep that
setting in tests. Some providers charge per version, metadata grows with
each version and old rows still need their original keys.

## A worked example

Rotate on the first write after the key passes 30 days. Leave trial scopes
on manual rotation.

```elixir
defmodule MyApp.RotationPolicy do
  @moduledoc """
  Rotate a scope's key when it is older than 30 days, opportunistically on the next
  write. Trial scopes are left on `:manual` — they are short-lived, and a trial that
  never converts is erased wholesale rather than rotated.

  Rotation here is best-effort by construction: `AshVault.Vault.Runtime` logs and
  continues with the existing key if the provider cannot rotate, so a slow key store
  never fails a customer write.
  """

  @behaviour AshVault.RotationPolicy

  alias AshVault.RotationPolicy

  @monthly %RotationPolicy{
    strategy: :age,
    max_age: Duration.new!(day: 30),
    rotate_on_write?: true
  }

  @manual %RotationPolicy{strategy: :manual}

  @impl AshVault.RotationPolicy
  @spec policy(term(), AshVault.Context.t()) :: RotationPolicy.t()
  def policy(scope, _context) do
    # Read-only, in-memory lookup. `policy/2` is on every write's hot path.
    if MyApp.Tenants.trial?(scope), do: @manual, else: @monthly
  end
end
```

Use the resolved `scope` to select a policy per tenant. `AshVault.Context.t()`
also identifies the resource and field. A write to a sensitive field can
trigger rotation sooner, but the new key version applies to the whole scope.

## Wiring it up

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault,
    key_provider: MyApp.KeyProviders.Sql,
    rotation_policy: MyApp.RotationPolicy
end
```

Configure the policy on the vault that owns the provider.

## The alternative: don't

If all tenants rotate on a fixed schedule, use a job with the default
`:manual` policy.

```
# once a quarter, per tenant
mix ash_vault.rotate MyApp.Accounts.Organization --all-tenants MyApp.Accounts.list_tenant_ids/0 --yes
```

A scheduled job gives you a record of each run and keeps the work off the
write path. Use a custom policy when the timing depends on the write.

## Testing it

Use `test/ash_vault/rotation_policy_test.exs` as a starting point.

* Pass `due?/3` a fixed `now`. Test the cutoff and one second on either side.
* Check that `:manual`, `:provider` and a missing `created_at` never trigger rotation.
* Encrypt twice and inspect `key_version` with `AshVault.Envelope.decode/1`
  after each write.
* Use `AshVault.Test.Support.FailingRotateProvider` to check that an ordinary
  rotation failure leaves the write intact. Check separately that
  `{:error, :destroyed}` stops the write.

## Related

* `AshVault.RotationPolicy`, `AshVault.RotationPolicies.Manual`
* [Rotation](../topics/rotation.md)
* [Operations](../topics/operations.md) — `mix ash_vault.rotate`, `mix ash_vault.key_info`
