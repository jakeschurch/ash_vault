# Getting started

You'll encrypt a user's email, read it back through Ash and inspect the
bytes in PostgreSQL. Then you'll erase the tenant's keys and try the same
read again.

Use a development app with Ash and `ash_postgres` already configured. Create
a fresh tenant for the example. The last step permanently destroys its keys.

## 1. Add the dependency

```elixir
# mix.exs
def deps do
  [
    {:ash, "~> 3.37 and >= 3.37.2"},
    {:ash_postgres, "~> 2.15 and >= 2.15.2"},
    {:ash_vault, "~> 0.3.1"}
  ]
end
```

```
mix deps.get
```

Add `:ash_vault` to your formatter's `import_deps` so it recognises the DSL.

```elixir
# .formatter.exs
[
  import_deps: [:ash, :ash_postgres, :ash_vault]
]
```

## 2. Pick a key provider

**Keep the key store separate from the database.** Restoring a database
backup must never restore the keys that decrypt it.

| Provider | Use it for |
|---|---|
| `AshVault.KeyProviders.Memory` | tests only — keys die with the process |
| `AshVault.KeyProviders.Local` | single-node deployments, homelab, dev with persistence |
| `AshVault.KeyProviders.OpenBao` | multiple nodes, with keys exported to the application |
| `AshVault.KeyProviders.OpenBaoTransit` | multiple nodes, with encryption and decryption in OpenBao |

We'll use `Local`. It stores keys on disk, so you can restart IEx and still
read your data. Add `priv/ash_vault_keys/` to `.gitignore`, then initialise
the key directory once.

```
mix ash_vault.local.init priv/ash_vault_keys
```

```
Initialised AshVault key root: /home/you/my_app/priv/ash_vault_keys
  mode:     0700
  sentinel: .ash_vault_root

Back this directory up separately from the database, and exclude it from the
database backup job. See the AshVault.KeyProviders.Local moduledoc.
```

> #### `priv/` is fine for development and wrong for production {: .warning}
>
> In production, put the key root on its own volume, for example
> `/var/lib/my_app/ash_vault_keys`. Exclude it from the database backup
> job. Restoring both the data and the keys would undo erasure.

Configure the root under your OTP app and add the vault's children to
your supervision tree. You'll define `MyApp.Vault` in the next step.

```elixir
# config/runtime.exs — under your own OTP application, not AshVault's
config :my_app, AshVault.KeyProviders.Local,
  root: System.get_env("ASH_VAULT_KEY_ROOT", "priv/ash_vault_keys")
```

```elixir
# lib/my_app/application.ex
def start(_type, _args) do
  children =
    [MyApp.Repo] ++ MyApp.Vault.child_specs() ++ [MyAppWeb.Endpoint]

  Supervisor.start_link(children, strategy: :one_for_one, name: MyApp.Supervisor)
end
```

`MyApp.Vault.child_specs/0` adds the `Local` GenServer. If you switch to
`OpenBao`, you can keep the same supervision tree. The provider doesn't
need its own child.

You already initialised the key directory with the Mix task. For deployments,
you can use `setup/0` instead. Run it once before starting the supervisor.

```elixir
# a deploy step, a release command, or a `mix my_app.setup` task
:ok = MyApp.Vault.setup()
```

For `Local`, `setup/0` creates the configured key directory and a marker file
called `.ash_vault_root`. If either is missing at startup, `Local` refuses to
start. Otherwise a failed mount could look like an empty key store.

For `OpenBao`, `setup/0` mounts the KV-v2 engine that holds tombstones.
For `Memory`, it returns `:ok` without doing any work.

## 3. Define a vault

The vault selects the provider, cipher, envelope format, scope and rotation
policy. For this example you only need to specify the provider.

```elixir
# lib/my_app/vault.ex
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.Local
end
```

The defaults are `AshVault.Ciphers.AES.GCM`, `AshVault.Envelope.V1`,
`AshVault.Scopes.AshTenant` and `AshVault.RotationPolicies.Manual` — AES-256-GCM,
per-tenant keys and manual rotation.

## 4. Add `ash_vault` to a resource

```elixir
# lib/my_app/accounts/user.ex
defmodule MyApp.Accounts.User do
  use Ash.Resource,
    domain: MyApp.Accounts,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshVault]

  ash_vault do
    vault MyApp.Vault

    encrypt :email

    decrypt_by_default [:email]
  end

  postgres do
    table "users"
    repo MyApp.Repo
  end

  multitenancy do
    strategy :attribute
    attribute :org_id
  end

  attributes do
    uuid_primary_key :id
    attribute :org_id, :uuid, allow_nil?: false, public?: true
    attribute :name, :string, public?: true
    attribute :email, :string, public?: true
  end

  actions do
    default_accept :*
    defaults [:read, :destroy, create: :*]

    update :update do
      primary? true
      require_atomic? false
    end
  end
end
```

* `encrypt :email` takes the type, constraints and nullability from the
  `:email` attribute. At compile time AshVault replaces that attribute with a
  private `:binary` attribute called `encrypted_email` and an `:email`
  calculation that decrypts it.
* `decrypt_by_default [:email]` loads the calculation for you. You can also
  load it explicitly, like any other Ash calculation.
* The default scope is the Ash tenant. Here, `org_id` identifies the tenant.
  Pass it on every read and write.
* You can drop `require_atomic? false` if your other changes support atomic
  updates. `AshVault.Changes.Encrypt` scrubs plaintext from the changeset on
  both paths.

## 5. Generate and run the migration

```
mix ash.codegen add_encrypted_users
mix ash.migrate
```

Check the generated migration. You should see an `encrypted_email bytea`
column and no `email` column. Generating the schema doesn't require any keys.

## 6. Write and read

```
iex -S mix
```

```elixir
org_id = Ecto.UUID.generate()

user =
  MyApp.Accounts.User
  |> Ash.Changeset.for_create(:create, %{org_id: org_id, name: "Ada", email: "ada@example.com"},
    tenant: org_id
  )
  |> Ash.create!()

user.email
#=> "ada@example.com"
```

On the first write, `current_key/1` creates version 1 of the tenant's key.
Read the row back with the same tenant.

```elixir
[found] = Ash.read!(MyApp.Accounts.User, tenant: org_id)

found.email
#=> "ada@example.com"
```

If you left out `decrypt_by_default`, load `:email` explicitly.

```elixir
MyApp.Accounts.User
|> Ash.Query.load([:email])
|> Ash.read!(tenant: org_id)
```

## 7. Verify the column holds ciphertext

In the same IEx session, query PostgreSQL directly. This example assumes the
row you just wrote is the only one in `users`.

```elixir
%{rows: [[blob]]} = MyApp.Repo.query!("SELECT encrypted_email FROM users LIMIT 1")

# An AshVault envelope: "AV" magic, then the envelope version byte.
<<"AV", 1::8, _rest::binary>> = blob

# And no trace of the plaintext anywhere in it.
String.contains?(blob, "ada@example.com")
#=> false

String.contains?(blob, "example.com")
#=> false
```

Check that the table has no plaintext `email` column.

```elixir
MyApp.Repo.query!("""
SELECT column_name FROM information_schema.columns
WHERE table_name = 'users' AND column_name = 'email'
""").rows
#=> []
```

Decode the envelope to inspect the cipher and key version.

```elixir
AshVault.Envelope.decode(blob)
#=> {:ok,
#=>  %{
#=>    version: 1,
#=>    cipher: "aes_256_gcm_v1",
#=>    key_version: 1,
#=>    nonce: <<...12 bytes...>>,
#=>    tag: <<...16 bytes...>>,
#=>    ciphertext: <<...>>
#=>  }}
```

If you rotate the tenant's key now, new writes use version 2. This row
still decrypts with version 1.

Find the tenant's key directory in IEx. The directory name is the tenant id
encoded with URL-safe Base64.

```elixir
AshVault.KeyProviders.Local.scope_dir(org_id)
#=> the directory name for that tenant
```

In your shell, replace `<scope_dir>` with that name. Use `ls -A` to see the
hidden marker file.

```
$ ls -A priv/ash_vault_keys/
.ash_vault_root  <scope_dir>

$ ls "priv/ash_vault_keys/<scope_dir>/"
meta.json  v1.key
```

## 8. See what erasure does

Only run this on the fresh tenant you created above. It destroys **all** of
that tenant's keys in this vault, including any older versions.

```elixir
:ok = AshVault.destroy_keys!(MyApp.Vault, org_id)
```

Try the same read again.

```elixir
Ash.read(MyApp.Accounts.User, tenant: org_id)
#=> {:error, %Ash.Error.Invalid{errors: [%AshVault.Errors.KeyDestroyed{...}]}}
```

```
Encryption key for scope "<org_id>" (version 1) has been destroyed.

This data was cryptographically erased and cannot be recovered.
```

The row hasn't changed. Its ciphertext is now unreadable, including copies
in database backups, provided no copies of the keys survive.

`Local` records a tombstone beside the scope directory. It checks that
tombstone before decryption and refuses to create another key for the same
scope. Restoring just the old scope directory won't remove the tombstone.
Restoring an entire key store can undo erasure.

You can also destroy the keys with a Mix task. Pass the resource and
replace `<org_id>` with the tenant id. For an active scope the task asks
you to type the scope back, even with `--yes`. If you already ran the
IEx example, it reports that the scope was destroyed.

```
mix ash_vault.destroy_keys MyApp.Accounts.User --tenant "<org_id>"
```

## Where to go next

* [Architecture](../topics/architecture.md) — what the five layers do and why the envelope
  carries a key version
* [Tenant-scoped encryption](../topics/tenant-scoped-encryption.md) — how the tenant
  becomes a key, and the scope-agreement rule the verifier enforces
* [Crypto-erasure](../topics/crypto-erasure.md) — the guarantee in detail, plus the
  operational checklist to run through before you rely on it
* [Threat model](../topics/threat-model.md) — what erasure covers and where it stops
* [Operations](../topics/operations.md) — provider setup, backups and error handling
* [Migrating from plaintext](../topics/migrating-from-plaintext.md) — if the column already
  has data in it

## Notes and gotchas

**If you are not multitenant**, use the global scope. Both the vault and the resource must
say so — the verifier requires the resource to restate a non-default scope:

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault,
    key_provider: AshVault.KeyProviders.Local,
    scope: AshVault.Scopes.Global
end

ash_vault do
  vault MyApp.Vault
  scope :global
  encrypt :email
end
```

One key lineage for the whole application, so rotation and erasure are application-wide.

**You cannot filter or sort on an encrypted field.** The decrypt calculation is
`filterable?: false, sortable?: false`, because randomized AEAD ciphertext supports
neither. See [Searchable fields](../topics/searchable-fields.md).

**Tenant-scoped reads and writes need a tenant.** Pass it in background
jobs and Mix tasks too. Otherwise you'll get `AshVault.Errors.MissingScope`.

```
Cannot encrypt MyApp.Accounts.User.email because no Ash tenant was present.

This resource uses tenant-scoped encryption.
Pass a tenant when executing the Ash action or configure another AshVault scope.
```

**Keep the key directory safe.** Running `git clean -xfd` in this app can
delete the ignored directory under `priv/`. Without those keys you won't be
able to read the encrypted values again.
