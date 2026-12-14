# AshVault

AshVault encrypts attributes on [Ash](https://ash-hq.org) resources. You write
`email` through Ash and read it back as a string. PostgreSQL stores the ciphertext
in `encrypted_email`. By default each tenant has its own keys.

Say you delete a customer's rows on Tuesday and restore Monday's backup on Friday.
The rows come back. If you also destroyed that tenant's keys, the restored values
stay unreadable. Other tenants can still read their data.

That only works if you keep keys out of database backups. The key provider records
a **tombstone** when you destroy a scope so a later write can't recreate its keys.

[Getting started](documentation/tutorials/getting-started.md) walks through setup
and migrations. The [example app](https://github.com/jakeschurch/ash_vault/tree/main/example)
runs a backup, erasure and restore against PostgreSQL.

## Example

This example uses the Local provider and the organization ID as the tenant.
Configure the key directory and supervise `MyApp.Vault.child_specs()` as shown in
[Getting started](documentation/tutorials/getting-started.md).

```elixir
defmodule MyApp.Vault do
  use AshVault.Vault, key_provider: AshVault.KeyProviders.Local
end

defmodule MyApp.Accounts.User do
  use Ash.Resource,
    domain: MyApp.Accounts,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshVault]

  ash_vault do
    vault MyApp.Vault

    encrypt :email
    encrypt :ssn, encrypt_nil?: false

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
    attribute :email, :string, public?: true
    attribute :ssn, :string, public?: true
  end

  actions do
    default_accept :*
    defaults [:read, :destroy, create: :*, update: :*]
  end
end
```

Pass the tenant when you create a user. The `decrypt_by_default` option loads
`email` on reads. Load `ssn` explicitly when you need it.

```elixir
user =
  MyApp.Accounts.User
  |> Ash.Changeset.for_create(:create, %{org_id: org.id, email: "ada@example.com"},
    tenant: org.id
  )
  |> Ash.create!()

MyApp.Accounts.User
|> Ash.get!(user.id, tenant: org.id)
|> Map.fetch!(:email)
#=> "ada@example.com"
```

Check the stored value for that user. The first three bytes identify a version 1
AshVault envelope.

```elixir
%{rows: [[blob]]} =
  MyApp.Repo.query!("SELECT encrypted_email FROM users WHERE id = $1", [Ecto.UUID.dump!(user.id)])

<<"AV", 1::8, _rest::binary>> = blob
String.contains?(blob, "ada@example.com")
#=> false
```

**Only run this on a disposable tenant.** Erasure is irreversible and affects every
resource that shares the scope, including contacts or other records using the same keys.

```elixir
:ok = AshVault.destroy_keys!(MyApp.Vault, org.id)

Ash.read(MyApp.Accounts.User, tenant: org.id)
#=> {:error, %Ash.Error.Invalid{errors: [%AshVault.Errors.KeyDestroyed{}]}}
```

## Choosing a key provider

| Provider | Use it for | Where the keys live |
|---|---|---|
| `AshVault.KeyProviders.Memory` | Tests | In the provider process. A restart loses the keys. |
| `AshVault.KeyProviders.Local` | A single node | Files on a separate volume, outside database snapshots. |
| `AshVault.KeyProviders.OpenBao` | Multiple nodes with local encryption | OpenBao Transit exports key bytes to the application. |
| `AshVault.KeyProviders.OpenBaoTransit` | Keys that must stay in OpenBao | Transit encrypts and decrypts each value on the server. |

Use `AshVault.Ciphers.OpenBaoTransit` with the non-exporting provider. Each value
requires network requests, so load only the fields you need. Searchable fields
require a provider that supplies lookup keys.

## Working with encrypted fields

* **Reads and writes.** AES-256-GCM uses a fresh nonce for each write. The scope,
  resource and field are authenticated with the ciphertext. Moving a value to
  another tenant or field breaks authentication.
* **Search.** Set `searchable? true` for equality lookups and `unique? true` for a
  unique index on the lookup token. Anyone with the database can see which rows
  share a value within a scope. You can't sort or filter the decrypted calculation.
* **Rotation.** Each envelope records its cipher and key version. Rotation changes
  the key for new writes. Existing rows still use the recorded version.
* **Failures.** A destroyed key, a missing key, an unavailable provider and a failed
  integrity check need different responses. See [Operations](documentation/topics/operations.md)
  for the error types and recovery steps.

## Installation

Requires Ash 3.37.2 or later within 3.x. PostgreSQL applications should use
AshPostgres 2.15.2 or later within 2.x to include the tenant-isolation security fixes.

```elixir
def deps do
  [
    {:ash_vault, "~> 0.3.4"}
  ]
end
```

```elixir
# .formatter.exs
[import_deps: [:ash, :ash_postgres, :ash_vault]]
```

## Documentation

* [Getting started](documentation/tutorials/getting-started.md) and
  [running OpenBao in Kubernetes](documentation/how-to/openbao-in-kubernetes.md)
* [Architecture](documentation/topics/architecture.md),
  [tenant scopes](documentation/topics/tenant-scoped-encryption.md) and
  [using two vaults](documentation/topics/two-vaults.md)
* [Migrating plaintext](documentation/topics/migrating-from-plaintext.md) or
  [moving existing encrypted fields](documentation/topics/legacy-expand.md)
* [Searchable fields](documentation/topics/searchable-fields.md),
  [MACs](documentation/topics/key-purposes-and-macs.md),
  [macaroons](documentation/topics/macaroons.md) and
  [credential rotation](documentation/topics/macaroon-rotation.md)
* [Key rotation](documentation/topics/rotation.md),
  [crypto-erasure](documentation/topics/crypto-erasure.md) and
  [operations](documentation/topics/operations.md)

You can supply your own [key provider](documentation/how-to/writing-a-key-provider.md),
[cipher](documentation/how-to/writing-a-cipher.md), [scope](documentation/how-to/writing-a-scope.md)
or [rotation policy](documentation/how-to/writing-a-rotation-policy.md).
The design notes cover [Cloak.Vault](documentation/adr/0001-no-cloak-vault.md)
and [error handling](documentation/adr/0002-distinguishable-crypto-errors.md).

## Limits

Ash policies control who can read a field. The application sees plaintext during
encryption and decryption. A compromised process can see it too. Encryption leaves
metadata and ciphertext length visible, and erasure can't remove plaintext already
copied to logs, exports or downstream services. Review the
[threat model](documentation/topics/threat-model.md) before deployment.

## Development

```
mix deps.get
mix test              # no Docker required
mix test.all          # adds the :postgres and :openbao suites
mix docs
```

`mix test` runs without services. For `mix test.all`, start PostgreSQL on
`localhost:5432` and OpenBao on `127.0.0.1:8200` with stock Transit at `transit`
and the initialized retirement plugin at `ashvault-transit`. Run one PostgreSQL
suite at a time because the restore tests recreate the test database.

## License

See `LICENSE`.
