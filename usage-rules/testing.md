# Testing code that uses AshVault

In this repository, `mix test` uses `ASHVAULT_BACKEND=memory` by default and
needs no services. Run `ASHVAULT_BACKEND=openbao mix test` for PostgreSQL, stock
Transit at `transit` and the initialized retirement plugin at `ashvault-transit`.
Use `BAO_ADDR` and `BAO_TOKEN` for the Elixir suites. The Go tests use the same
backend selector and start their own disposable Raft server.

## Use the Memory provider

`AshVault.KeyProviders.Memory` loses its keys when the process exits. Use it
only for development and tests. Start it under its default name and use
`async: false` because the vault shares that name across tests.

```elixir
# a test module or a test/support case template
setup do
  start_supervised!({AshVault.KeyProviders.Memory, name: AshVault.KeyProviders.Memory})
  :ok
end
```

Choose the provider when you compile the vault. This example reads the choice
from your application configuration.

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault,
    key_provider: Application.compile_env(:my_app, :key_provider, AshVault.KeyProviders.OpenBao)
end

# config/test.exs
config :my_app, :key_provider, AshVault.KeyProviders.Memory
```

If your supervision tree already includes `MyApp.Vault.child_specs()` and the
vault uses Memory, skip `start_supervised!`. Starting a second instance under
the same name fails with `already_started`. In releases, use a runtime flag
to control startup. Mix may be unavailable.

## Always pass a tenant

Default scope is the tenant, so every action in a test needs one, including reads and lookups:

```elixir
tenant = Ash.UUID.generate()   # unique per test: scopes share one Memory provider
user = Ash.create!(User, %{email: "a@b.com"}, tenant: tenant)
assert Ash.get!(User, user.id, tenant: tenant, load: [:email]).email == "a@b.com"
```

Use a fresh tenant per test; keys are minted on first write and live as long as the provider
process.

## What to assert

- Round trip: write, then read with `load: [:email]` (or `decrypt_by_default`).
- Ciphertext at rest: query the raw column (`encrypted_email`) and assert it starts with
  `<<"AV", 1::8, _::binary>>` and does not contain the plaintext.
- Erasure: `AshVault.destroy_keys!(MyApp.Vault, tenant)`, then assert the read returns an
  `Ash.Error.Invalid` whose `errors` include `%AshVault.Errors.KeyDestroyed{}`. Do not assert
  on `CiphertextIntegrityFailed` or on an empty result.
- Missing tenant: assert an error, not "no rows": `AshVault.Errors.MissingScope` from
  `filter_by/4` or `:by_<field>`; an Ash-multitenant resource fails Ash's tenant check first.
- Lookups: `AshVault.Query.filter_by/4` or the `:by_<field>` action with `tenant:`.
- Rotation: `AshVault.rotate_key!(MyApp.Vault, tenant)` then confirm old rows still decrypt.

## Pitfalls

- A Memory provider that is not started yields `AshVault.Errors.ProviderUnavailable`, not a
  crash. Do not "fix" it by rescuing the error; start the provider.
- Keys die with the process. Do not assert persistence across restarts with Memory; use
  `Local` for that.
- Destroyed scopes are tombstoned for the life of the provider process. Use a new tenant, not
  the same one, after a destroy test.
- A `searchable?` field's `normalize:` applies on write: assert the normalized value comes back.
- Never print or `inspect` decrypted values in test failures you ship to CI logs.
