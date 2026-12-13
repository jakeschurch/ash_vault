# Two vaults in one application

Most applications can point every resource at one vault. If you need a
second provider, define another vault module. `use AshVault.Vault` fixes
the provider, cipher, envelope, scope and rotation policy at compile time.

This lets `AshVault.Vault.verify_key_sizes!/2` compare the provider's
`key_bytes/0` with the cipher's requirements. Pairing
`key_type: "aes128-gcm96"` with a 256-bit cipher raises `ArgumentError`
during compilation. At runtime `AshVault.Vault.Runtime` calls the configured
provider directly.

## When you actually need two

You might be migrating from `AshVault.KeyProviders.Local` to
`AshVault.KeyProviders.OpenBao`. You might also want to run the same resources
against several providers, as the acceptance tests and `example/` app do.

Where the same resource needs to use either vault, pass a `fun/2` resolver to
the `vault` DSL entry. Reads, writes and key lifecycle actions call it with
the resource and normalized `ash_context`.

## The pattern

```elixir
defmodule MyApp.Vault.Local do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.Local
end

defmodule MyApp.Vault.Bao do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.OpenBao
end

defmodule MyApp.Vault do
  @moduledoc "Which vault the application is currently encrypting with."

  @spec current() :: module()
  def current do
    case Application.get_env(:my_app, :key_provider, "openbao") do
      "local" -> MyApp.Vault.Local
      _ -> MyApp.Vault.Bao
    end
  end

  @doc "The `fun/2` vault form the resources declare."
  @spec resolve(module() | Spark.Dsl.t(), term()) :: module()
  def resolve(_resource, _context), do: current()
end
```

Point each resource at the resolver.

```elixir
ash_vault do
  vault &MyApp.Vault.resolve/2
  scope :tenant

  encrypt :email
end
```

Use the same vault for supervision and setup.

```elixir
# lib/my_app/application.ex
children = [MyApp.Repo] ++ MyApp.Vault.current().child_specs()

# a deploy step
:ok = MyApp.Vault.current().setup()
```

## The hazard

**Keep the resolver stable for the lifetime of a row.** A different provider
may have no matching key or may return a different key for the same version.
The latter produces `AshVault.Errors.CiphertextIntegrityFailed`, the same error
you'd see if the ciphertext changed.

A test that only checks for a failed read after erasure can pass for the wrong
reason. Check the resolver first, then assert that the failed read reports
`AshVault.Errors.KeyDestroyed`.

```elixir
setup do
  assert MyApp.Vault.resolve(MyApp.Accounts.User, %{}) == MyApp.Vault.Bao
  :ok
end
```

Use a deployment setting such as application config or an environment variable
read at boot. If the resolver depends on an actor, request header or process
dictionary entry, the next request could pick a different vault for the same row.

## What a migration between providers looks like

1. Define the second vault and keep the resolver pointing at the first.
2. Start the new provider with `child_specs/0` and run `setup/0`.
3. Pause readers and writers before changing ciphertext in place. Switching
   the resolver alone would leave existing rows encrypted under the old keys.
4. Pause erasures during the switch or coordinate them across both providers.
   Recreate all existing tombstones in the new provider before it can mint
   keys. Skip erased scopes during migration.
5. Use a migration task to call `decrypt!/2` on the old vault and `encrypt!/2`
   on the new vault with the correct scope, resource and field. Rebuild lookup
   tokens for searchable fields if the lookup keys change.
6. Verify each migrated value through the new vault before switching the
   resolver and resuming traffic. Once all resources use the new vault,
   you can point them at it directly and remove the resolver.

If you retain old keys to read backups, destroy each erased scope in **both**
providers and require success from both. The resource action only targets the
resolved vault. Retire the old keys when the last backup that needs them expires.
